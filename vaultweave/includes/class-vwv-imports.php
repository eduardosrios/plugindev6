<?php
/**
 * Bounded native entity transfer and additive contained-folder import.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Coordinates typed transfer receipts; main owns native import and scheduling.
 *
 * @since 1.0.0
 */
final class VWV_Imports {

	/**
	 * Trusted current root, subject and job resolver.
	 *
	 * @var callable|null
	 */
	private static $vwv_context = null;
	/**
	 * Main native idempotent import effect.
	 *
	 * @var callable|null
	 */
	private static $vwv_apply = null;
	/**
	 * Main native outcome/quiescence reconciliation.
	 *
	 * @var callable|null
	 */
	private static $vwv_reconcile = null;

	/**
	 * One synchronous manager selection; never persisted or reusable authority.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_reviewed_step = array();

	/**
	 * Registers trusted bootstrap services, never request-provided callbacks.
	 *
	 * @since 1.0.0
	 * @param callable $context Current root/subject/configuration resolver.
	 * @param callable $apply Native effect, returning an actual file ID.
	 * @param callable $reconcile Native effect/quiescence reconciliation.
	 * @return void
	 */
	public static function vwv_set_bridge( callable $context, callable $apply, callable $reconcile ) {
		self::$vwv_context   = $context;
		self::$vwv_apply     = $apply;
		self::$vwv_reconcile = $reconcile;
	}

	/**
	 * Returns immutable work ceilings, not administrator-controlled settings.
	 *
	 * @since 1.0.0
	 * @return array
	 */
	public static function vwv_limits() {
		return array(
			'data_bytes'        => 4194304,
			'rows'              => 100,
			'versions'          => 20,
			'members'           => 100,
			'member_bytes'      => 67108864,
			'total_bytes'       => 268435456,
			'seconds'           => 20,
			'step_rows'         => 10,
			'folder_entries'    => 1000,
			'folder_depth'      => 8,
			'completed_batches' => 512,
			'batches'           => 20,
			'mappings'          => 2000,
		);
	}

	/**
	 * Parses a fixed versioned format without granting import authority.
	 *
	 * Row validation is separate so mixed-validity batches retain exact row errors.
	 *
	 * @since 1.0.0
	 * @param string $format json, xml or csv.
	 * @param string $bytes Bounded exact UTF-8 input, optionally with UTF-8 BOM.
	 * @return array|WP_Error Fixed schema and raw rows, or structural error.
	 */
	public static function vwv_parse( $format, $bytes ) {
		if ( ! is_string( $bytes ) || strlen( $bytes ) > 4194304 || ! in_array( $format, array( 'json', 'xml', 'csv' ), true ) ) {
			return self::vwv_error( 'format' );
		}
		if ( str_starts_with( $bytes, "\xef\xbb\xbf" ) ) {
			$bytes = substr( $bytes, 3 );
		}
		if ( 1 !== preg_match( '//u', $bytes ) || str_contains( $bytes, "\0" ) ) {
			return self::vwv_error( 'encoding' );
		}
		if ( 'json' === $format ) {
			$result = self::vwv_json( $bytes, true );
		} elseif ( 'xml' === $format ) {
			$result = self::vwv_xml( $bytes );
		} else {
			$result = self::vwv_csv( $bytes );
		}
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		if ( ! is_array( $result ) || array_diff( array_keys( $result ), array( 'schema', 'records' ) ) || 1 !== ( $result['schema'] ?? null ) || ! is_array( $result['records'] ?? null ) || ! array_is_list( $result['records'] ) || count( $result['records'] ) > 100 ) {
			return self::vwv_error( 'envelope' );
		}
		return $result;
	}

	/**
	 * Provides a real fixed-format example; CSV is metadata, never byte backup.
	 *
	 * @since 1.0.0
	 * @param string $format json, xml or csv.
	 * @return array|WP_Error Bytes and MIME for the requested example.
	 */
	public static function vwv_sample( $format ) {
		$bytes = "Example document.\n";
		$row   = self::vwv_new_row( 'example_document', 'example.txt', strlen( $bytes ), hash( 'sha256', $bytes ), 0, VWV_Policy::vwv_defaults() );
		return self::vwv_encode(
			array(
				'schema'  => 1,
				'records' => array( $row ),
			),
			$format
		);
	}

	/**
	 * Lists exact supported row columns for customer samples and native parsers.
	 *
	 * @since 1.0.0
	 * @return array
	 */
	private static function vwv_columns() {
		return array( 'key', 'kind', 'title', 'description', 'owner', 'current', 'recipients', 'fields', 'policy', 'passwords', 'versions', 'package' );
	}

	/**
	 * Decodes native JSON and rejects duplicate object keys before coercion.
	 *
	 * @since 1.0.0
	 * @param string $bytes Bounded UTF-8 JSON.
	 * @param bool   $envelope Whether the top-level records value must be a JSON array.
	 * @return mixed
	 */
	private static function vwv_json( $bytes, bool $envelope = false ) {
		if ( ! json_validate( $bytes, 24 ) ) {
			return self::vwv_error( 'json' );
		}
		$length        = strlen( $bytes );
		$stack         = array();
		$records_array = false;
		for ( $index = 0; $index < $length; ++$index ) {
			$character = $bytes[ $index ];
			if ( '"' === $character ) {
				$start = $index;
				while ( ++$index < $length ) {
					if ( '\\' === $bytes[ $index ] ) {
						++$index;
					} elseif ( '"' === $bytes[ $index ] ) {
						break;
					}
				}
				$top = count( $stack ) - 1;
				if ( 0 <= $top && $stack[ $top ]['object'] && $stack[ $top ]['key'] ) {
					$key = json_decode( substr( $bytes, $start, $index - $start + 1 ), true );
					$key = 'key:' . $key;
					if ( isset( $stack[ $top ]['keys'][ $key ] ) ) {
						return self::vwv_error( 'duplicate_key' );
					}
					if ( $envelope && 0 === $top && 'key:records' === $key ) {
						// JSON validation guarantees the property separator and a value.
						$offset        = $index + 1 + strspn( $bytes, ": \t\r\n", $index + 1 );
						$records_array = '[' === $bytes[ $offset ];
					}
					$stack[ $top ]['keys'][ $key ] = true;
					$stack[ $top ]['key']          = false;
				}
			} elseif ( '{' === $character || '[' === $character ) {
				$stack[] = array(
					'object' => '{' === $character,
					'key'    => '{' === $character,
					'keys'   => array(),
				);
			} elseif ( '}' === $character || ']' === $character ) {
				array_pop( $stack );
			} elseif ( ',' === $character && $stack ) {
				$top                  = count( $stack ) - 1;
				$stack[ $top ]['key'] = $stack[ $top ]['object'];
			}
		}
		if ( $envelope && ! $records_array ) {
			return self::vwv_error( 'envelope' );
		}
		return json_decode( $bytes, true, 24, JSON_BIGINT_AS_STRING );
	}

	/**
	 * Parses only the fixed three-level XML grammar, without DTD/entities/network.
	 *
	 * @since 1.0.0
	 * @param string $bytes Bounded XML.
	 * @return array|WP_Error
	 */
	private static function vwv_xml( $bytes ) {
		if ( ! class_exists( 'XMLReader' ) || preg_match( '/<!\s*(?:DOCTYPE|ENTITY)/i', $bytes ) ) {
			return self::vwv_error( 'xml_definition' );
		}
		$previous = libxml_use_internal_errors( true );
		libxml_clear_errors();
		$reader = new XMLReader();
		try {
			if ( ! $reader->XML( $bytes, null, LIBXML_NONET ) || ! $reader->setParserProperty( XMLReader::LOADDTD, false ) || ! $reader->setParserProperty( XMLReader::SUBST_ENTITIES, false ) ) {
				return self::vwv_error( 'xml' );
			}
			$stack   = array();
			$records = array();
			$row     = array();
			$text    = '';
			$seen    = false;
			$closed  = false;
			$nodes   = 0;
			while ( $reader->read() ) {
				if ( ++$nodes > 50000 ) {
					return self::vwv_error( 'xml_nodes' );
				}
				$type  = $reader->nodeType;
				$name  = $reader->localName;
				$depth = count( $stack );
				if ( XMLReader::ELEMENT === $type ) {
					if ( 0 === $depth ) {
						if ( $seen || $closed || 'vaultweave' !== $name || '1' !== $reader->getAttribute( 'schema' ) || null !== $reader->getAttributeNo( 1 ) ) {
							return self::vwv_error( 'xml_root' );
						}
						$seen = true;
						if ( $reader->isEmptyElement ) {
							$closed = true;
							continue;
						}
					} elseif ( 1 === $depth ) {
						if ( 'record' !== $name || null !== $reader->getAttributeNo( 0 ) || $reader->isEmptyElement || count( $records ) >= 100 ) {
							return self::vwv_error( 'xml_record' );
						}
						$row = array();
					} elseif ( 2 === $depth ) {
						if ( ! in_array( $name, self::vwv_columns(), true ) || array_key_exists( $name, $row ) || null !== $reader->getAttributeNo( 0 ) ) {
							return self::vwv_error( 'xml_field' );
						}
						$text = '';
						if ( $reader->isEmptyElement ) {
							$row[ $name ] = '';
							continue;
						}
					} else {
						return self::vwv_error( 'xml_depth' );
					}
					$stack[] = $name;
				} elseif ( XMLReader::END_ELEMENT === $type ) {
					if ( ! $stack || array_pop( $stack ) !== $name ) {
						return self::vwv_error( 'xml_structure' );
					}
					if ( 3 === $depth ) {
						$row[ $name ] = $text;
					} elseif ( 2 === $depth ) {
						$records[] = self::vwv_cells( $row );
					} else {
						$closed = true;
					}
				} elseif ( in_array( $type, array( XMLReader::TEXT, XMLReader::CDATA, XMLReader::WHITESPACE, XMLReader::SIGNIFICANT_WHITESPACE ), true ) ) {
					$value = $reader->value;
					if ( 3 === $depth ) {
						$text .= $value;
						if ( strlen( $text ) > 262144 ) {
							return self::vwv_error( 'xml_text' );
						}
					} elseif ( '' !== trim( $value ) ) {
						return self::vwv_error( 'xml_text' );
					}
				} else {
					return self::vwv_error( 'xml_node' );
				}
			}
			return $seen && $closed && ! $stack && ! libxml_get_errors() ? array(
				'schema'  => 1,
				'records' => $records,
			) : self::vwv_error( 'xml' );
		} finally {
			$reader->close();
			libxml_clear_errors();
			libxml_use_internal_errors( $previous );
		}
	}

	/**
	 * Decodes fixed CSV with explicit empty escape and strict quote grammar.
	 *
	 * @since 1.0.0
	 * @param string $bytes Bounded CSV.
	 * @return array|WP_Error
	 */
	private static function vwv_csv( $bytes ) {
		$quoted = false;
		$after  = false;
		$start  = true;
		$length = strlen( $bytes );
		for ( $index = 0; $index < $length; ++$index ) {
			$character = $bytes[ $index ];
			if ( $quoted ) {
				if ( '"' === $character ) {
					if ( $index + 1 < $length && '"' === $bytes[ $index + 1 ] ) {
						++$index;
					} else {
						$quoted = false;
						$after  = true;
					}
				}
			} elseif ( in_array( $character, array( ',', "\r", "\n" ), true ) ) {
				$after = false;
				$start = true;
			} elseif ( '"' === $character && $start ) {
				$quoted = true;
				$start  = false;
			} elseif ( $after || '"' === $character ) {
				return self::vwv_error( 'csv_quote' );
			} else {
				$start = false;
			}
		}
		if ( $quoted ) {
			return self::vwv_error( 'csv_quote' );
		}
		$stream = new SplTempFileObject();
		$stream->fwrite( $bytes );
		$stream->rewind();
		if ( array( 'vaultweave', '1' ) !== $stream->fgetcsv( ',', '"', '' ) || self::vwv_columns() !== $stream->fgetcsv( ',', '"', '' ) ) {
			return self::vwv_error( 'csv_header' );
		}
		$records = array();
		while ( ! $stream->eof() ) {
			$cells = $stream->fgetcsv( ',', '"', '' );
			if ( array( null ) === $cells && $stream->eof() ) {
				break;
			}
			if ( ! is_array( $cells ) || count( $cells ) !== count( self::vwv_columns() ) || count( $records ) >= 100 ) {
				return self::vwv_error( 'csv_columns' );
			}
			foreach ( $cells as &$cell ) {
				if ( str_starts_with( $cell, "'" ) && isset( $cell[1] ) && ( in_array( $cell[1], array( "'", "\t", "\r", "\n" ), true ) || preg_match( '/^[\x00-\x20\p{Z}\p{C}]*[=+@\-]/u', substr( $cell, 1 ) ) ) ) {
					$cell = substr( $cell, 1 );
				}
			}
			unset( $cell );
			$records[] = self::vwv_cells( array_combine( self::vwv_columns(), $cells ) );
		}
		return array(
			'schema'  => 1,
			'records' => $records,
		);
	}

	/**
	 * Converts native CSV/XML cells without coercing malformed JSON types.
	 *
	 * @since 1.0.0
	 * @param array $cells Exact fixed column map.
	 * @return array
	 */
	private static function vwv_cells( array $cells ) {
		if ( array_diff( self::vwv_columns(), array_keys( $cells ) ) ) {
			return array( 'invalid' => 'columns' );
		}
		if ( ! preg_match( '/^(?:0|[1-9][0-9]{0,15})$/D', $cells['owner'] ) ) {
			return array( 'invalid' => 'owner' );
		}
		$cells['owner'] = (int) $cells['owner'];
		foreach ( array( 'recipients', 'fields', 'policy', 'passwords', 'versions', 'package' ) as $key ) {
			$value = self::vwv_json( $cells[ $key ] );
			if ( is_wp_error( $value ) || ! is_array( $value ) ) {
				return array( 'invalid' => $key );
			}
			$cells[ $key ] = $value;
		}
		return $cells;
	}

	/**
	 * Encodes the exact entity grammar with reversible formula-safe CSV cells.
	 *
	 * @since 1.0.0
	 * @param array  $document Validated fixed entity document.
	 * @param string $format Native transfer format.
	 * @return array|WP_Error
	 */
	private static function vwv_encode( array $document, $format ) {
		if ( ! in_array( $format, array( 'json', 'xml', 'csv' ), true ) ) {
			return self::vwv_error( 'format' );
		}
		if ( 'json' === $format ) {
			$bytes = wp_json_encode( $document, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION );
			$mime  = 'application/json';
		} else {
			if ( 'xml' === $format ) {
				if ( ! class_exists( 'XMLWriter' ) ) {
					return self::vwv_error( 'xml_unavailable' );
				}
				$writer = new XMLWriter();
				$writer->openMemory();
				$writer->startDocument( '1.0', 'UTF-8' );
				$writer->startElement( 'vaultweave' );
				$writer->writeAttribute( 'schema', '1' );
			} else {
				$stream = new SplTempFileObject();
				$stream->fputcsv( array( 'vaultweave', '1' ), ',', '"', '' );
				$stream->fputcsv( self::vwv_columns(), ',', '"', '' );
			}
			foreach ( $document['records'] as $row ) {
				$cells = array();
				foreach ( self::vwv_columns() as $key ) {
					$cells[ $key ] = is_array( $row[ $key ] ) ? wp_json_encode( $row[ $key ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION ) : (string) $row[ $key ];
				}
				if ( 'xml' === $format ) {
					$writer->startElement( 'record' );
					foreach ( $cells as $key => $value ) {
						$writer->writeElement( $key, $value );
					}
					$writer->endElement();
				} else {
					foreach ( $cells as &$cell ) {
						if ( preg_match( '/^[\x00-\x20\p{Z}\p{C}]*[=+@\-]/u', $cell ) || ( '' !== $cell && in_array( $cell[0], array( "'", "\t", "\r", "\n" ), true ) ) ) {
							$cell = "'" . $cell;
						}
					}
					unset( $cell );
					$stream->fputcsv( array_values( $cells ), ',', '"', '' );
				}
			}
			if ( 'xml' === $format ) {
				$writer->endElement();
				$writer->endDocument();
				$bytes = $writer->outputMemory();
				$mime  = 'application/xml';
			} else {
				$stream->rewind();
				$bytes = '';
				while ( ! $stream->eof() ) {
					$bytes .= $stream->fread( 65536 );
					if ( strlen( $bytes ) > 4194304 ) {
						return self::vwv_error( 'export_size' );
					}
				}
				$mime = 'text/csv';
			}
		}
		return is_string( $bytes ) && strlen( $bytes ) <= 4194304 ? array(
			'bytes'     => $bytes,
			'mime'      => $mime,
			'extension' => $format,
			'records'   => count( $document['records'] ),
		) : self::vwv_error( 'export_size' );
	}

	/**
	 * Creates a deterministic single-source folder row using native policy fields.
	 *
	 * @since 1.0.0
	 * @param string $key Stable source row identity.
	 * @param string $path Configured-root relative source.
	 * @param int    $size Actual bounded source length.
	 * @param string $hash Actual source SHA256.
	 * @param int    $owner Native configured owner.
	 * @param array  $policy Actual native source policy.
	 * @return array
	 */
	private static function vwv_new_row( $key, $path, $size, $hash, $owner, array $policy ) {
		$version             = substr( hash( 'sha256', 'version:' . $key ), 0, 24 );
		$member              = substr( hash( 'sha256', 'member:' . $key ), 0, 24 );
		$type                = wp_check_filetype( wp_basename( $path ) );
		$passwords           = self::vwv_passwords( array( 'file' => $policy ) );
		$policy['passwords'] = array();
		return array(
			'key'         => $key,
			'kind'        => 'document',
			'title'       => wp_basename( $path ),
			'description' => '',
			'owner'       => $owner,
			'current'     => $version,
			'recipients'  => $policy['users'],
			'fields'      => array(),
			'policy'      => array( 'file' => $policy ),
			'passwords'   => $passwords,
			'versions'    => array(
				array(
					'key'     => $version,
					'created' => 0,
					'notes'   => '',
					'members' => array(
						array(
							'key'    => $member,
							'name'   => wp_basename( $path ),
							'mime'   => $type['type'] ? $type['type'] : 'application/octet-stream',
							'size'   => $size,
							'sha256' => $hash,
							'source' => array(
								'type' => 'local',
								'path' => $path,
							),
						),
					),
				),
			),
			'package'     => array(),
		);
	}

	/**
	 * Removes secrets while preserving native password requirement descriptors.
	 *
	 * @since 1.0.0
	 * @param array $policies Ordered native scoped policies.
	 * @return array
	 */
	private static function vwv_passwords( array $policies ) {
		$result = array();
		foreach ( $policies as $scope => $policy ) {
			foreach ( $policy['passwords'] as $key => $entry ) {
				$result[ $scope ][ $key ] = array(
					'required' => true,
					'starts'   => $entry['starts'],
					'expires'  => $entry['expires'],
					'max_uses' => $entry['max_uses'],
				);
			}
		}
		return $result;
	}

	/**
	 * Supplies the native CLI export when no existing bridge handles it.
	 *
	 * @since 1.0.0
	 * @param mixed $bridges Existing operator filter value.
	 * @return mixed Existing value with the available CLI export bridge.
	 */
	public static function vwv_cli_bridges( $bridges ) {
		if ( is_array( $bridges ) && ! is_callable( $bridges['export'] ?? null ) ) {
			$bridges['export'] = array( __CLASS__, 'vwv_cli_export' );
		}
		return $bridges;
	}

	/**
	 * Exports the authorized files as a private native CLI manifest.
	 *
	 * @since 1.0.0
	 * @param array $principal Existing sealed native operator principal.
	 * @param array $input Typed operation input with the authorized file IDs.
	 * @return array|WP_Error Native JSON transfer envelope or current failure.
	 */
	public static function vwv_cli_export( array $principal, array $input ): array|WP_Error {
		if ( 'cli' !== ( $principal['channel'] ?? null ) || '' !== ( $principal['key'] ?? null ) || is_wp_error( VWV_API::vwv_verify_principal( $principal, 'export' ) ) ) {
			return self::vwv_error( 'export_permission' );
		}
		if ( 'json' !== ( $input['format'] ?? 'json' ) ) {
			return self::vwv_error( 'format' );
		}
		$files = $input['files'] ?? null;
		return is_array( $files ) ? self::vwv_export( $files, $principal['user'], 'json' ) : self::vwv_error( 'selection' );
	}

	/**
	 * Exports actual owned entities and all referenced package children.
	 *
	 * Every metadata/byte policy is checked; exported references contain no bytes.
	 *
	 * @since 1.0.0
	 * @param array         $ids Explicit positive native file IDs.
	 * @param int           $actor Actual current authorized subject.
	 * @param string        $format json, xml or csv.
	 * @param callable|null $reader Optional trusted synchronous member reader with the
	 *                              vwv_with_plaintext signature. Default null uses the
	 *                              ordinary current-user reader. Never request data.
	 * @return array|WP_Error
	 */
	public static function vwv_export( array $ids, $actor, $format, ?callable $reader = null ) {
		if ( ! array_is_list( $ids ) || ! $ids || count( $ids ) > 100 || count( array_unique( $ids, SORT_REGULAR ) ) !== count( $ids ) ) {
			return self::vwv_error( 'selection' );
		}
		if ( ! in_array( $format, array( 'json', 'xml', 'csv' ), true ) ) {
			return self::vwv_error( 'format' );
		}
		$read             = $reader ?? array( 'VWV_File_Runtime', 'vwv_with_plaintext' );
		$deadline         = microtime( true ) + 20;
		$rows             = array();
		$snapshots        = array();
		$source_snapshots = array();
		$bytes            = 0;
		$total            = count( $ids );
		for ( $index = 0; $index < $total; ++$index ) {
			$id = $ids[ $index ];
			if ( ! is_int( $id ) || 1 > $id || count( $ids ) > 100 || microtime( true ) > $deadline ) {
				return self::vwv_error( 'selection' );
			}
			$context = self::vwv_authority( 'export', $actor, '', $id );
			$record  = VWV_Store::vwv_record( $id );
			if ( is_wp_error( $context ) || is_wp_error( $record ) || ! self::vwv_owned( $record, $actor ) ) {
				return self::vwv_error( 'export_permission' );
			}
			if ( get_current_user_id() === $actor ) {
				$prepared = is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ? VWV_Commerce_Runtime::vwv_prepare_consumer( array( $id ) ) : new WP_Error( 'vwv_purchase_unavailable', __( 'Current paid access preparation is unavailable.', 'vaultweave' ) );
				if ( is_wp_error( $prepared ) ) {
					return $prepared;
				}
			}
			if ( true !== VWV_Policy::vwv_visible( $id, $actor ) || true !== VWV_Policy::vwv_check( $id, $actor, $context['context'] ) ) {
				return self::vwv_error( 'export_permission' );
			}
			$policies = self::vwv_native_policies( $id );
			if ( is_wp_error( $policies ) ) {
				return $policies;
			}
			$passwords = self::vwv_passwords( $policies );
			foreach ( $policies as &$policy ) {
				$policy['passwords'] = array();
			}
			unset( $policy );
			$package = $record['integration']['package'] ?? null;
			if ( null !== $package && ( ! is_array( $package ) || ! class_exists( 'VWV_Packages' ) || is_wp_error( VWV_Packages::vwv_validate( $package ) ) ) ) {
				return self::vwv_error( 'package' );
			}
			$row      = array(
				'key'         => 'file_' . $id,
				'kind'        => null === $package ? 'document' : 'package',
				'title'       => $record['title'],
				'description' => $record['description'],
				'owner'       => $record['owner'],
				'current'     => $record['current'] ?? '',
				'recipients'  => $policies['file']['users'],
				'fields'      => $record['fields'] ?? array(),
				'policy'      => $policies,
				'passwords'   => $passwords,
				'versions'    => array(),
				'package'     => array(),
			);
			$versions = $record['versions'] ?? array();
			if ( ! is_array( $versions ) || count( $versions ) > 20 ) {
				return self::vwv_error( 'version_limit' );
			}
			$member_count = 0;
			foreach ( $versions as $key => $version ) {
				if ( ! is_array( $version ) || ! is_array( $version['members'] ?? null ) || count( $version['members'] ) + $member_count > 100 ) {
					return self::vwv_error( 'member_limit' );
				}
				$member_count += count( $version['members'] );
				$entry         = array(
					'key'     => $key,
					'created' => $version['created'] ?? 0,
					'notes'   => $version['notes'] ?? '',
					'members' => array(),
				);
				foreach ( $version['members'] ?? array() as $member ) {
					$current = VWV_File_Runtime::vwv_identity( $id, $key, $member['id'] ?? '' );
					if ( is_wp_error( $current ) || ! self::vwv_hex( $key, 24 ) || ! is_array( $current ) ) {
						return self::vwv_error( 'export_source' );
					}
					$hash   = call_user_func(
						$read,
						$id,
						$key,
						$member['id'],
						'extract',
						$context['context'],
						static function ( $bytes ) use ( $deadline ) {
							return self::vwv_hash( $bytes['path'], $bytes['size'], $deadline );
						}
					);
					$bytes += $current['size'];
					if ( 268435456 < $bytes || is_wp_error( $hash ) || ! hash_equals( $current['sha256'], $hash ) ) {
						return self::vwv_error( 'source_integrity' );
					}
					$entry['members'][] = array(
						'key'    => $member['id'],
						'name'   => $member['name'],
						'mime'   => $member['mime'],
						'size'   => $member['size'],
						'sha256' => $member['sha256'],
						'source' => array(
							'type' => 'local',
							'path' => $member['path'],
						),
					);
					$source_snapshots[] = array( $id, $key, $member['id'], $current );
				}
				$row['versions'][] = $entry;
			}
			foreach ( $package['members'] ?? array() as $entry ) {
				$child = $entry['file'];
				if ( $child === $id ) {
					return self::vwv_error( 'package_cycle' );
				}
				if ( ! in_array( $child, $ids, true ) ) {
					$ids[] = $child;
					$total = count( $ids );
				}
				$entry['file']    = 'file_' . $child;
				$row['package'][] = $entry;
			}
			$validated = self::vwv_row( $row );
			if ( is_wp_error( $validated ) || ! self::vwv_safe_data( $validated ) ) {
				return self::vwv_error( 'export_metadata' );
			}
			$rows[]           = $validated;
			$snapshots[ $id ] = array(
				'record' => self::vwv_digest( $record ),
				'policy' => self::vwv_digest( self::vwv_native_policies( $id ) ),
			);
		}
		foreach ( $snapshots as $id => $snapshot ) {
			$context  = self::vwv_authority( 'export', $actor, '', $id );
			$record   = VWV_Store::vwv_record( $id );
			$policies = self::vwv_native_policies( $id );
			if ( is_wp_error( $context ) || is_wp_error( $record ) || is_wp_error( $policies ) || self::vwv_digest( $record ) !== $snapshot['record'] || self::vwv_digest( $policies ) !== $snapshot['policy'] || ! self::vwv_owned( $record, $actor ) || true !== VWV_Policy::vwv_visible( $id, $actor ) || true !== VWV_Policy::vwv_check( $id, $actor, $context['context'] ) || microtime( true ) > $deadline ) {
				return self::vwv_error( 'export_changed' );
			}
		}
		foreach ( $source_snapshots as $source ) {
			$current = VWV_File_Runtime::vwv_identity( $source[0], $source[1], $source[2] );
			$context = self::vwv_authority( 'export', $actor, '', $source[0] );
			$hash    = is_wp_error( $current ) || is_wp_error( $context ) ? self::vwv_error( 'export_changed' ) : call_user_func(
				$read,
				$source[0],
				$source[1],
				$source[2],
				'extract',
				$context['context'],
				static function ( $bytes ) use ( $deadline ) {
					return self::vwv_hash( $bytes['path'], $bytes['size'], $deadline );
				}
			);
			if ( is_wp_error( $current ) || is_wp_error( $hash ) || $current !== $source[3] || ! hash_equals( $current['sha256'], $hash ) ) {
				return self::vwv_error( 'export_changed' );
			}
		}
		return self::vwv_encode(
			array(
				'schema'  => 1,
				'records' => $rows,
			),
			$format
		);
	}

	/**
	 * Reads exact inherited native policy scopes for serialization only.
	 *
	 * Authorization remains exclusively in VWV_Policy.
	 *
	 * @since 1.0.0
	 * @param int $id Native file ID.
	 * @return array|WP_Error
	 */
	private static function vwv_native_policies( $id ) {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$keys = array( 'global' => 'global' );
		foreach ( array( 'category', 'folder' ) as $kind ) {
			$terms = wp_get_object_terms( $id, 'vwv_' . $kind, array( 'fields' => 'ids' ) );
			if ( is_wp_error( $terms ) || ! is_array( $terms ) ) {
				return self::vwv_error( 'policy_scope' );
			}
			foreach ( $terms as $term ) {
				$ancestors = get_ancestors( $term, 'vwv_' . $kind, 'taxonomy' );
				if ( ! is_int( $term ) || 1 > $term || ! is_array( $ancestors ) ) {
					return self::vwv_error( 'policy_scope' );
				}
				foreach ( array_merge( array_reverse( $ancestors ), array( $term ) ) as $parent ) {
					if ( ! is_int( $parent ) || 1 > $parent ) {
						return self::vwv_error( 'policy_scope' );
					}
					$keys[ $kind . ':' . $parent ] = $kind . ':' . $parent;
				}
			}
		}
		$keys['file'] = $id;
		$result       = array();
		foreach ( $keys as $scope => $key ) {
			if ( ! array_key_exists( $key, $state['policies'] ) ) {
				if ( 'file' === $scope ) {
					$result[ $scope ] = VWV_Policy::vwv_defaults();
				}
				continue;
			}
			$policy = $state['policies'][ $key ];
			if ( ! is_array( $policy ) || ! $policy ) {
				return self::vwv_error( 'policy_scope' );
			}
			$policy = VWV_Policy::vwv_validate( $policy );
			if ( is_wp_error( $policy ) ) {
				return $policy;
			}
			$result[ $scope ] = $policy;
		}
		return $result;
	}

	/**
	 * Resolves current native subject and main-approved root without impersonation.
	 *
	 * Job proof must be verified by main against its actual current claimed job.
	 * A supplied actor or browser job flag is never such a proof.
	 *
	 * @since 1.0.0
	 * @param string $operation Exact requested operation.
	 * @param int    $actor Actual subject, or exact main-attested job owner.
	 * @param string $root Root selector, never a filesystem path.
	 * @param int    $file Optional native export target.
	 * @return array|WP_Error
	 */
	private static function vwv_authority( $operation, $actor, $root, $file = 0 ) {
		if ( ! is_int( $actor ) || 1 > $actor || ! is_string( $root ) || ( '' !== $root && ! self::vwv_key( $root ) ) || ! is_callable( self::$vwv_context ) || ! get_userdata( $actor ) ) {
			return self::vwv_error( 'context' );
		}
		try {
			$context = call_user_func( self::$vwv_context, $operation, $actor, $root, $file );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'context' );
		}
		if ( ! is_array( $context ) || true !== ( $context['enabled'] ?? null ) || ( $context['actor'] ?? null ) !== $actor || ! self::vwv_hex( $context['revision'] ?? null, 32 ) || ! is_string( $context['job'] ?? null ) || ( '' !== $context['job'] && ! self::vwv_hex( $context['job'], 64 ) ) || ! is_array( $context['context'] ?? null ) ) {
			return self::vwv_error( 'context' );
		}
		$current = get_current_user_id();
		if ( ( $current !== $actor && ( 0 !== $current || '' === $context['job'] ) ) || ( ! user_can( $actor, 'manage_vwv' ) && ! user_can( $actor, 'upload_vwv' ) && ! user_can( $actor, 'manage_own_vwv' ) ) ) {
			return self::vwv_error( 'actor' );
		}
		if ( '' !== $root ) {
			if ( ! is_string( $context['root'] ?? null ) || ! is_dir( $context['root'] ) || is_link( $context['root'] ) || ! is_int( $context['owner'] ?? null ) || 1 > $context['owner'] || ! get_userdata( $context['owner'] ) || ( ! user_can( $actor, 'manage_vwv' ) && ( $actor !== $context['owner'] || ! user_can( $actor, 'upload_vwv' ) ) ) || ! is_array( $context['policy'] ?? null ) ) {
				return self::vwv_error( 'root_configuration' );
			}
			$actual = realpath( $context['root'] );
			if ( false === $actual || dirname( $actual ) === $actual || is_wp_error( VWV_Policy::vwv_validate( $context['policy'] ) ) ) {
				return self::vwv_error( 'root_configuration' );
			}
			$context['root'] = wp_normalize_path( $actual );
		}
		return $context;
	}

	/**
	 * Checks native file-management ownership separately from delivery policy.
	 *
	 * @since 1.0.0
	 * @param array $record Native current record.
	 * @param int   $actor Actual subject.
	 * @return bool
	 */
	private static function vwv_owned( array $record, $actor ) {
		return user_can( $actor, 'manage_vwv' ) || ( ( $record['owner'] ?? null ) === $actor && user_can( $actor, 'manage_own_vwv' ) );
	}

	/**
	 * Validates the exact existing native metadata shapes without source authority.
	 *
	 * @since 1.0.0
	 * @param mixed $row One fixed entity row.
	 * @return array|WP_Error
	 */
	private static function vwv_row( $row ) {
		if ( ! is_array( $row ) || ! self::vwv_safe_data( $row ) || array_diff( array_keys( $row ), self::vwv_columns() ) || array_diff( self::vwv_columns(), array_keys( $row ) ) || strlen( wp_json_encode( $row ) ) > 262144 || ! self::vwv_key( $row['key'] ) || ! in_array( $row['kind'], array( 'document', 'package' ), true ) || ! self::vwv_text( $row['title'], 255 ) || '' === $row['title'] || sanitize_text_field( $row['title'] ) !== $row['title'] || ! self::vwv_text( $row['description'], 16384 ) || ! is_int( $row['owner'] ) || 0 > $row['owner'] || ! is_string( $row['current'] ) || ( '' !== $row['current'] && ! self::vwv_hex( $row['current'], 24 ) ) ) {
			return self::vwv_error( 'row_shape' );
		}
		foreach ( array( 'recipients', 'fields', 'policy', 'passwords', 'versions', 'package' ) as $key ) {
			if ( ! is_array( $row[ $key ] ) ) {
				return self::vwv_error( 'row_type' );
			}
		}
		if ( ! array_is_list( $row['recipients'] ) || count( $row['recipients'] ) > 100 || ! array_is_list( $row['versions'] ) || count( $row['versions'] ) > 20 || ! array_is_list( $row['package'] ) || count( $row['package'] ) > 100 || ( 'document' === $row['kind'] && ( ! $row['versions'] || $row['package'] ) ) || ( 'package' === $row['kind'] && ! $row['package'] ) ) {
			return self::vwv_error( 'row_limit' );
		}
		foreach ( $row['recipients'] as $id ) {
			if ( ! is_int( $id ) || 1 > $id ) {
				return self::vwv_error( 'recipient' );
			}
		}
		$fields = VWV_Documents::vwv_validate_fields( $row['fields'] );
		if ( is_wp_error( $fields ) ) {
			return $fields;
		}
		$row['fields']      = $fields;
		$row['description'] = wp_kses_post( $row['description'] );
		$versions           = array();
		$members            = 0;
		foreach ( $row['versions'] as $version ) {
			if ( ! is_array( $version ) || array_diff( array_keys( $version ), array( 'key', 'created', 'notes', 'members' ) ) || ! self::vwv_hex( $version['key'] ?? null, 24 ) || isset( $versions[ $version['key'] ] ) || ! is_int( $version['created'] ?? null ) || 0 > $version['created'] || ! self::vwv_text( $version['notes'] ?? null, 4096 ) || ! is_array( $version['members'] ?? null ) || ! array_is_list( $version['members'] ) || ! $version['members'] ) {
				return self::vwv_error( 'version' );
			}
			$versions[ $version['key'] ] = true;
			$keys                        = array();
			foreach ( $version['members'] as $member ) {
				if ( ++$members > 100 || ! is_array( $member ) || array_diff( array_keys( $member ), array( 'key', 'name', 'mime', 'size', 'sha256', 'source' ) ) || ! self::vwv_hex( $member['key'] ?? null, 24 ) || isset( $keys[ $member['key'] ] ) || ! self::vwv_text( $member['name'] ?? null, 240 ) || '' === $member['name'] || wp_basename( $member['name'] ) !== $member['name'] || str_contains( $member['name'], '\\' ) || ! is_string( $member['mime'] ?? null ) || ! preg_match( '#^[a-z0-9.+-]+/[a-z0-9.+-]+$#iD', $member['mime'] ) || ! is_int( $member['size'] ?? null ) || 0 > $member['size'] || 67108864 < $member['size'] || ! self::vwv_hex( $member['sha256'] ?? null, 64 ) || ! is_array( $member['source'] ?? null ) ) {
					return self::vwv_error( 'member' );
				}
				$source = $member['source'];
				if ( 'local' === ( $source['type'] ?? null ) ) {
					if ( array_diff( array_keys( $source ), array( 'type', 'path' ) ) || ! self::vwv_relative( $source['path'] ?? null ) ) {
						return self::vwv_error( 'source_path' );
					}
				} elseif ( 'media' === ( $source['type'] ?? null ) ) {
					if ( array_diff( array_keys( $source ), array( 'type', 'id' ) ) || ! is_int( $source['id'] ?? null ) || 1 > $source['id'] ) {
						return self::vwv_error( 'media' );
					}
				} else {
					return self::vwv_error( 'source_type' );
				}
				$keys[ $member['key'] ] = true;
			}
		}
		if ( ( $row['versions'] && ! isset( $versions[ $row['current'] ] ) ) || ( ! $row['versions'] && '' !== $row['current'] ) ) {
			return self::vwv_error( 'current_version' );
		}
		foreach ( $row['passwords'] as $scope => $passwords ) {
			if ( ! self::vwv_scope( $scope ) || ! is_array( $passwords ) || count( $passwords ) > 100 ) {
				return self::vwv_error( 'password_descriptor' );
			}
			foreach ( $passwords as $key => $password ) {
				if ( ! self::vwv_key( $key, 128 ) || ! is_array( $password ) || array_diff( array_keys( $password ), array( 'required', 'starts', 'expires', 'max_uses' ) ) || true !== ( $password['required'] ?? null ) ) {
					return self::vwv_error( 'password_descriptor' );
				}
				foreach ( array( 'starts', 'expires', 'max_uses' ) as $key ) {
					if ( ! is_int( $password[ $key ] ?? null ) || 0 > $password[ $key ] ) {
						return self::vwv_error( 'password_descriptor' );
					}
				}
				if ( 0 < $password['expires'] && $password['starts'] >= $password['expires'] ) {
					return self::vwv_error( 'password_descriptor' );
				}
			}
		}
		$package_ids = array();
		foreach ( $row['package'] as $entry ) {
			if ( ! is_array( $entry ) || array_diff( array_keys( $entry ), array( 'id', 'file', 'version', 'member', 'name', 'title' ) ) || ! self::vwv_hex( $entry['id'] ?? null, 24 ) || isset( $package_ids[ $entry['id'] ] ) || ! self::vwv_key( $entry['file'] ?? null ) || $entry['file'] === $row['key'] || ! is_string( $entry['version'] ?? null ) || ( '' !== $entry['version'] && ! self::vwv_hex( $entry['version'], 24 ) ) || ! is_string( $entry['member'] ?? null ) || ( '' !== $entry['member'] && ! self::vwv_hex( $entry['member'], 24 ) ) || ! self::vwv_relative( $entry['name'] ?? null ) || ! self::vwv_text( $entry['title'] ?? null, 255 ) || '' === $entry['title'] ) {
				return self::vwv_error( 'package' );
			}
			$package_ids[ $entry['id'] ] = true;
		}
		return self::vwv_safe_data( $row ) ? $row : self::vwv_error( 'secret' );
	}

	/**
	 * Rejects non-native values and known credential fields in transferable data.
	 *
	 * Customer free text is not claimed to receive automatic secret recognition.
	 *
	 * @since 1.0.0
	 * @param mixed $value Typed transferable value.
	 * @param int   $depth Current bounded nesting.
	 * @return bool
	 */
	private static function vwv_safe_data( $value, $depth = 0 ) {
		if ( 20 < $depth || is_object( $value ) || is_resource( $value ) ) {
			return false;
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $key => $item ) {
				$descriptor = is_array( $item ) && 4 === count( $item ) && ! array_diff( array_keys( $item ), array( 'required', 'starts', 'expires', 'max_uses' ) ) && true === ( $item['required'] ?? null ) && is_int( $item['starts'] ?? null ) && is_int( $item['expires'] ?? null ) && is_int( $item['max_uses'] ?? null );
				if ( ! $descriptor && is_string( $key ) && preg_match( '/^(?:hash|password|token_digest|access_token|refresh_token|api_key|client_secret|secret|authorization|credentials)$/iD', $key ) ) {
					return false;
				}
				if ( ! self::vwv_safe_data( $item, $depth + 1 ) ) {
					return false;
				}
			}
		}
		return ! is_float( $value ) || is_finite( $value );
	}

	/**
	 * Validates relative native source paths without decoding ambiguous escapes.
	 *
	 * @since 1.0.0
	 * @param mixed $path Relative path.
	 * @return bool
	 */
	private static function vwv_relative( $path ) {
		if ( ! self::vwv_text( $path, 1024 ) || '' === $path || str_starts_with( $path, '/' ) || preg_match( '#[\\\\:%<>"|?*\p{C}]#u', $path ) || 8 < count( explode( '/', $path ) ) || ! Normalizer::isNormalized( $path, Normalizer::FORM_C ) || Normalizer::normalize( $path, Normalizer::FORM_KC ) !== $path ) {
			return false;
		}
		foreach ( explode( '/', $path ) as $part ) {
			if ( '' === $part || '.' === $part || '..' === $part || trim( $part ) !== $part || preg_match( '/[. ]$/D', $part ) || preg_match( '/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iD', $part ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Checks the existing native scoped policy identifiers.
	 *
	 * @since 1.0.0
	 * @param mixed $scope Transfer scope.
	 * @return bool
	 */
	private static function vwv_scope( $scope ) {
		return is_string( $scope ) && ( in_array( $scope, array( 'file', 'global' ), true ) || 1 === preg_match( '/^(?:category|folder):[1-9][0-9]{0,15}$/D', $scope ) );
	}

	/**
	 * Checks a canonical native rule/row identifier.
	 *
	 * @since 1.0.0
	 * @param mixed $value Identifier.
	 * @param int   $maximum Maximum encoded length.
	 * @return bool
	 */
	private static function vwv_key( $value, $maximum = 64 ) {
		return is_string( $value ) && strlen( $value ) <= $maximum && 1 === preg_match( '/^[a-z0-9][a-z0-9_-]*$/D', $value );
	}

	/**
	 * Checks an exact lower-case opaque identifier/hash.
	 *
	 * @since 1.0.0
	 * @param mixed $value Identifier.
	 * @param int   $length Exact length.
	 * @return bool
	 */
	private static function vwv_hex( $value, $length ) {
		return is_string( $value ) && strlen( $value ) === $length && 1 === preg_match( '/^[a-f0-9]+$/D', $value );
	}

	/**
	 * Validates bounded UTF-8 metadata without NUL or unsafe control characters.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate text.
	 * @param int   $maximum Encoded byte limit.
	 * @return bool
	 */
	private static function vwv_text( $value, $maximum ) {
		return is_string( $value ) && strlen( $value ) <= $maximum && 1 === preg_match( '//u', $value ) && ! preg_match( '/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', $value );
	}

	/**
	 * Hashes bounded exact bytes without modifying the source.
	 *
	 * @since 1.0.0
	 * @param string $path Previously contained native path.
	 * @param int    $size Exact expected size.
	 * @param float  $deadline Cooperative deadline.
	 * @return string|WP_Error
	 */
	private static function vwv_hash( $path, $size, $deadline ) {
		if ( ! is_int( $size ) || 0 > $size || 67108864 < $size ) {
			return self::vwv_error( 'source_size' );
		}
		try {
			$stream = new SplFileObject( $path, 'rb' );
			$hash   = hash_init( 'sha256' );
			$read   = 0;
			while ( ! $stream->eof() ) {
				$chunk = $stream->fread( 65536 );
				if ( false === $chunk || ( '' === $chunk && ! $stream->eof() ) || strlen( $chunk ) > $size - $read || microtime( true ) > $deadline ) {
					return self::vwv_error( 'source_changed' );
				}
				$read += strlen( $chunk );
				hash_update( $hash, $chunk );
			}
			return $read === $size ? hash_final( $hash ) : self::vwv_error( 'source_changed' );
		} catch ( RuntimeException $exception ) {
			return self::vwv_error( 'source_read' );
		}
	}

	/**
	 * Digests private typed snapshots without exporting their internal fields.
	 *
	 * @since 1.0.0
	 * @param mixed $value Snapshot.
	 * @return string
	 */
	private static function vwv_digest( $value ) {
		return hash( 'sha256', wp_json_encode( $value ) );
	}

	/**
	 * Validates sources and retains a bounded resumable batch without importing bytes.
	 *
	 * @since 1.0.0
	 * @param array  $document Fixed schema-one entity document.
	 * @param int    $actor Actual subject or main-verified claimed-job owner.
	 * @param string $root Configured root selector.
	 * @return array|WP_Error Safe progress DTO or explicit failure.
	 */
	public static function vwv_prepare( array $document, $actor, $root ) {
		if ( '' === $root || array_diff( array_keys( $document ), array( 'schema', 'records' ) ) || 1 !== ( $document['schema'] ?? null ) || ! is_array( $document['records'] ?? null ) || ! array_is_list( $document['records'] ) || count( $document['records'] ) > 100 || ! self::vwv_safe_data( $document ) || strlen( wp_json_encode( $document ) ) > 4194304 ) {
			return self::vwv_error( 'document' );
		}
		$context = self::vwv_authority( 'prepare', $actor, $root );
		if ( is_wp_error( $context ) ) {
			return new WP_Error( 'vwv_import_source_unavailable', __( 'The selected source is unavailable. Check its setup and permissions before trying the import again.', 'vaultweave' ) );
		}
		$deadline   = microtime( true ) + 20;
		$rows       = array();
		$keys       = array();
		$identities = array();
		$bytes      = 0;
		foreach ( $document['records'] as $number => $input ) {
			$row   = self::vwv_row( $input );
			$entry = array(
				'number'  => $number + 1,
				'key'     => '',
				'status'  => 'error',
				'error'   => '',
				'file'    => 0,
				'claim'   => '',
				'review'  => array(),
				'sources' => array(),
			);
			if ( is_wp_error( $row ) || isset( $keys[ $row['key'] ] ) ) {
				$entry['error'] = is_wp_error( $row ) ? $row->get_error_code() : 'vwv_import_duplicate_key';
				$rows[]         = $entry;
				continue;
			}
			$keys[ $row['key'] ]      = true;
			$entry['key']             = $row['key'];
			$entry['source_metadata'] = array_intersect_key( $row, array_flip( array( 'owner', 'recipients', 'policy', 'passwords' ) ) );
			$review                   = array();
			if ( ! get_userdata( $row['owner'] ) ) {
				$row['owner'] = $context['owner'];
				$review[]     = 'unknown_owner';
			} elseif ( ! user_can( $actor, 'manage_vwv' ) && $actor !== $row['owner'] ) {
				$entry['error'] = 'vwv_import_owner';
			}
			foreach ( $row['recipients'] as $recipient ) {
				if ( ! get_userdata( $recipient ) ) {
					$review[] = 'unknown_recipient';
				}
			}
			$policy = self::vwv_import_policy( $row );
			if ( is_wp_error( $policy ) ) {
				$review[]      = 'unrepresentable_policy';
				$row['policy'] = array( 'file' => VWV_Policy::vwv_defaults() );
			} else {
				$row['policy'] = $policy;
				if ( array_diff( array_keys( $policy ), array( 'file' ) ) ) {
					$review[] = 'inherited_policy_rebinding';
				}
			}
			if ( array_filter( $row['passwords'] ) ) {
				$review[] = 'password_reconfiguration';
			}
			if ( $review ) {
				$row['policy'] = array( 'file' => VWV_Policy::vwv_defaults() );
			}
			$sources = self::vwv_sources( $row, $context, $actor, $deadline );
			if ( is_wp_error( $sources ) ) {
				$entry['error'] = $sources->get_error_code();
			} else {
				foreach ( $sources as &$source ) {
					$bytes += $source['size'];
					if ( isset( $identities[ $source['identity'] ] ) || 268435456 < $bytes ) {
						$entry['error'] = 'vwv_import_source_limit';
					}
					$identities[ $source['identity'] ] = true;
					unset( $source['absolute_path'] );
				}
				unset( $source );
				$entry['sources'] = $sources;
			}
			$entry['review']    = array_values( array_unique( $review ) );
			$entry['row']       = $row;
			$entry['mapping']   = self::vwv_digest( array( $root, strtolower( $context['root'] ), $row['key'] ) );
			$entry['operation'] = self::vwv_digest( array( $entry['mapping'], $context['revision'], $row, $entry['sources'], $entry['review'], $entry['source_metadata'] ) );
			if ( '' === $entry['error'] ) {
				$entry['status'] = 'pending';
			}
			$rows[] = $entry;
		}
		$fresh = self::vwv_authority( 'prepare', $actor, $root );
		if ( is_wp_error( $fresh ) || self::vwv_root_fingerprint( $context ) !== self::vwv_root_fingerprint( $fresh ) || microtime( true ) > $deadline ) {
			return self::vwv_error( 'configuration_changed' );
		}
		$id                = self::vwv_digest( array( $actor, $root, self::vwv_root_fingerprint( $context ), $rows ) );
		$batch             = array(
			'actor'            => $actor,
			'root'             => $root,
			'revision'         => $context['revision'],
			'root_fingerprint' => self::vwv_root_fingerprint( $context ),
			'created'          => time(),
			'terminal'         => 0,
			'rows'             => $rows,
		);
		$batch['terminal'] = self::vwv_terminal( $batch ) ? time() : 0;
		if ( strlen( wp_json_encode( $batch ) ) > 4194304 ) {
			return self::vwv_error( 'batch_size' );
		}
		$room = self::vwv_make_room( $id, $actor, $root, $context, $deadline );
		if ( is_wp_error( $room ) ) {
			return $room; }
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $batch ) {
				$imports = self::vwv_state( $state );
				if ( is_wp_error( $imports ) ) {
					return $imports;
				}
				if ( isset( $imports['batches'][ $id ] ) ) {
					return $state;
				}
				if ( self::vwv_working_count( $imports ) >= 20 ) {
					return self::vwv_error( 'batch_capacity' );
				}
				$imports['batches'][ $id ] = $batch;
				return self::vwv_next( $state, $imports );
			}
		);
		return is_wp_error( $result ) ? $result : self::vwv_status( $id, $actor );
	}

	/**
	 * Enumerates an additive configured folder and prepares the next bounded batch.
	 *
	 * @since 1.0.0
	 * @param string $root Configured root selector.
	 * @param int    $actor Actual subject or main-verified claimed-job owner.
	 * @return array|WP_Error Progress including remaining new paths, or failure.
	 */
	public static function vwv_pull( $root, $actor ) {
		$context = self::vwv_authority( 'pull', $actor, $root );
		if ( is_wp_error( $context ) || '' === $root ) {
			return self::vwv_error( 'root_configuration' );
		}
		$deadline = microtime( true ) + 20;
		$pending  = array( '' );
		$paths    = array();
		$count    = 0;
		try {
			while ( $pending ) {
				$relative  = array_pop( $pending );
				$directory = new DirectoryIterator( $context['root'] . ( '' === $relative ? '' : '/' . $relative ) );
				foreach ( $directory as $entry ) {
					if ( $entry->isDot() ) {
						continue;
					}
					$path   = ( '' === $relative ? '' : $relative . '/' ) . $entry->getFilename();
					$actual = realpath( $context['root'] . '/' . $path );
					if ( ++$count > 1000 || microtime( true ) > $deadline || ! self::vwv_relative( $path ) || false === $actual || $entry->isLink() || strtolower( wp_normalize_path( $actual ) ) !== strtolower( $context['root'] . '/' . $path ) ) {
						return self::vwv_error( 'folder_limit_or_redirect' );
					}
					if ( $entry->isDir() ) {
						$pending[] = $path;
					} elseif ( $entry->isFile() ) {
						$paths[] = $path;
					} else {
						return self::vwv_error( 'source_type' );
					}
				}
			}
		} catch ( UnexpectedValueException $exception ) {
			return self::vwv_error( 'folder_read' );
		}
		sort( $paths, SORT_STRING );
		$control = is_callable( array( 'VWV_Protection', 'vwv_pull_control' ) ) ? VWV_Protection::vwv_pull_control( $root, $actor, '.htaccess', $context ) : false;
		if ( is_wp_error( $control ) ) {
			return $control;
		}
		if ( is_array( $control ) ) {
			$position = array_search( $control['relative'], $paths, true );
			if ( false === $position ) {
				return self::vwv_error( 'pull_control_changed' );
			}
			array_splice( $paths, $position, 1 );
		}
		$state   = VWV_Admission::vwv_read();
		$imports = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $imports ) ) {
			return $imports;
		}
		$rows            = array();
		$remaining       = 0;
		$error_paths     = array();
		$retained_errors = array();
		foreach ( $imports['batches'] as $batch_id => $batch ) {
			if ( $batch['root'] !== $root || self::vwv_root_fingerprint( $context ) !== $batch['root_fingerprint'] ) {
				continue;
			}
			foreach ( $batch['rows'] as $entry ) {
				if ( 'error' !== $entry['status'] || 1 !== count( $entry['row']['versions'] ?? array() ) || 1 !== count( $entry['row']['versions'][0]['members'] ?? array() ) ) {
					continue;
				}
				$member = $entry['row']['versions'][0]['members'][0];
				if ( 'local' === ( $member['source']['type'] ?? null ) && self::vwv_relative( $member['source']['path'] ?? null ) && self::vwv_hex( $member['sha256'] ?? null, 64 ) ) {
					$error_paths[ $member['source']['path'] ][ $member['sha256'] ] = array(
						'batch' => $batch_id,
						'row'   => $entry['number'],
						'error' => $entry['error'],
					);
				}
			}
		}
		foreach ( $paths as $path ) {
			$key     = 'path_' . substr( self::vwv_digest( $path ), 0, 32 );
			$mapping = self::vwv_digest( array( $root, strtolower( $context['root'] ), $key ) );
			$size    = filesize( $context['root'] . '/' . $path );
			$hash    = is_int( $size ) ? self::vwv_hash( $context['root'] . '/' . $path, $size, $deadline ) : self::vwv_error( 'source_size' );
			if ( is_wp_error( $hash ) ) {
				return $hash;
			}
			$existing = $imports['mappings'][ $mapping ] ?? null;
			if ( null === $existing && isset( $error_paths[ $path ][ $hash ] ) ) {
				$retained_errors[] = $error_paths[ $path ][ $hash ];
				continue;
			}
			if ( null !== $existing ) {
				if ( 'complete' !== ( $existing['status'] ?? null ) && 'review' !== ( $existing['status'] ?? null ) ) {
					return self::vwv_error( 'pull_busy' );
				}
				if ( ( $existing['pull_hash'] ?? null ) !== $hash ) {
					return self::vwv_error( 'changed_source_review' );
				}
				if ( ! self::vwv_existing_pull( $existing, $hash, $actor, $deadline ) ) {
					return self::vwv_error( 'existing_pull_needs_review' );
				}
				continue;
			}
			if ( count( $rows ) < 100 ) {
				$rows[] = self::vwv_new_row( $key, $path, $size, $hash, $context['owner'], $context['policy'] );
			} else {
				++$remaining;
			}
		}
		if ( is_array( $control ) ) {
			$current = VWV_Protection::vwv_pull_control( $root, $actor, $control['relative'], $context );
			if ( is_wp_error( $current ) ) {
				return $current;
			}
			if ( microtime( true ) > $deadline || $current !== $control ) {
				return self::vwv_error( 'pull_control_changed' );
			}
		}
		$result = self::vwv_prepare(
			array(
				'schema'  => 1,
				'records' => $rows,
			),
			$actor,
			$root
		);
		if ( ! is_wp_error( $result ) ) {
			$result['remaining_new_paths'] = $remaining;
			$result['enumerated_files']    = count( $paths );
			$result['retained_errors']     = $retained_errors;
			$result['needs_review']        = (bool) $retained_errors;
		}
		return $result;
	}

	/**
	 * Claims bounded work and verifies actual native effects outside CAS callbacks.
	 *
	 * @since 1.0.0
	 * @param string $id Immutable batch digest.
	 * @param int    $actor Actual subject or verified job owner.
	 * @param int    $limit Maximum rows handled during this call.
	 * @return array|WP_Error Safe progress or failure.
	 */
	public static function vwv_step( $id, $actor, $limit = 10 ) {
		$preflight = self::vwv_batch( $id, $actor, 'step' );
		if ( is_wp_error( $preflight ) ) {
			return $preflight;
		}
		return VWV_Source_Runtime::vwv_with_fence(
			'imports',
			'step',
			$actor,
			$preflight['root'],
			$id,
			static function () use ( $id, $actor, $limit ) {
				$context = null;
				$batch   = self::vwv_batch( $id, $actor, 'step', verified_context: $context );
				if ( is_wp_error( $batch ) || ! is_int( $limit ) || 1 > $limit || 10 < $limit || ! is_callable( self::$vwv_apply ) || ! is_callable( self::$vwv_reconcile ) ) {
					return self::vwv_error( 'execution' );
				}
				if ( isset( $batch['storage'] ) ) {
					$proof = VWV_Protection::vwv_completion_proof( $id, $actor );
					if ( is_wp_error( $proof ) ) {
						return $proof; }
					foreach ( $batch['rows'] as $row ) {
						if ( ( $proof['native'][ $row['file'] ] ?? null ) !== $row['native'] ) {
							return self::vwv_error( 'completed_changed' ); }
					}
					return self::vwv_status( $id, $actor );
				}
				$deadline = microtime( true ) + 20;
				$handled  = 0;
				$review   = self::$vwv_reviewed_step;
				if ( $review ) {
					if ( $review['used'] || $review['batch'] !== $id || $review['actor'] !== $actor || get_current_user_id() !== $actor || ! current_user_can( 'manage_vwv' ) || '' === $review['session'] || wp_get_session_token() !== $review['session'] || ! isset( $batch['rows'][ $review['index'] ] ) ) {
						return self::vwv_error( 'recovery_review_changed' );
					}
					self::$vwv_reviewed_step['used'] = true;
				}
				$indices = $review ? array( $review['index'] ) : array_keys( $batch['rows'] );
				usort(
					$indices,
					static function ( $left, $right ) use ( $batch ) {
						return ( 'package' === ( $batch['rows'][ $left ]['row']['kind'] ?? null ) ) <=> ( 'package' === ( $batch['rows'][ $right ]['row']['kind'] ?? null ) );
					}
				);
				foreach ( $indices as $index ) {
					$entry = $batch['rows'][ $index ];
					if ( $handled >= $limit || microtime( true ) > $deadline ) {
						break;
					}
					if ( ! in_array( $entry['status'], array( 'pending', 'uncertain', 'processing' ), true ) ) {
						continue;
					}
					// Give package verification a fresh request deadline.
					if ( 0 < $handled && 'package' === ( $entry['row']['kind'] ?? null ) ) {
						break;
					}
					++$handled;
					// The first pending Media row can use this same fenced admission before any row effect.
					$admitted = 1 === $handled && ! $review && 'media' === $batch['root'] && 'pending' === $entry['status']
						? array(
							'batch'   => $batch,
							'context' => $context,
						)
						: null;
					$result   = self::vwv_execute( $id, $index, $actor, $deadline, $review ? $review['selection'] : null, $admitted );
					if ( is_wp_error( $result ) ) {
						return $result;
					}
				}
				return self::vwv_status( $id, $actor );
			}
		);
	}


	/**
	 * Runs one reviewed row through original Protection and Imports orchestration.
	 *
	 * The private selector exists only for this synchronous call. It supplies no
	 * publication proof and is cleared even if the original orchestration fails.
	 *
	 * @since 1.0.0
	 * @param string $id Exact current batch.
	 * @param int    $index Reviewed row index.
	 * @param int    $actor Genuine current manager.
	 * @param array  $selection Exact identifiers and displayed-row fingerprint.
	 * @return array|WP_Error Original protected progress or a truthful refusal.
	 */
	public static function vwv_review_interrupted( $id, $index, $actor, array $selection ) {
		$batch = self::vwv_batch( $id, $actor, 'step' );
		if ( is_wp_error( $batch ) || self::$vwv_reviewed_step || get_current_user_id() !== $actor || ! current_user_can( 'manage_vwv' ) || '' === wp_get_session_token() || ! is_int( $index ) || $index < 0 || ! isset( $batch['rows'][ $index ] ) || isset( $batch['storage'] ) || array_keys( $selection ) !== array( 'operation', 'claim', 'mapping', 'configuration', 'review_digest' ) || ! self::vwv_hex( $selection['operation'], 64 ) || ! self::vwv_hex( $selection['claim'], 64 ) || ! self::vwv_hex( $selection['mapping'], 64 ) || ! is_int( $selection['configuration'] ) || ! self::vwv_hex( $selection['review_digest'], 64 ) ) {
			return self::vwv_error( 'recovery_review' );
		}
		$state         = VWV_Admission::vwv_read();
		$entry         = $batch['rows'][ $index ];
		$mapping       = is_array( $state ) ? ( $state['imports']['mappings'][ $entry['mapping'] ?? '' ] ?? null ) : null;
		$configuration = is_array( $state ) ? ( $state['sources']['revision'] ?? null ) : null;
		$fingerprint   = self::vwv_digest( array( $id, $index, $batch['root'], $batch['revision'], $batch['root_fingerprint'], $entry, $mapping, $configuration ) );
		if ( ! in_array( $entry['status'], array( 'processing', 'uncertain' ), true ) || 0 !== $entry['file'] || count( $entry['recovery_history'] ?? array() ) >= 16 || ! is_array( $mapping ) || array_keys( $mapping ) !== array( 'operation', 'batch', 'claim', 'status', 'file', 'pull_hash' ) || $mapping['operation'] !== $entry['operation'] || $mapping['batch'] !== $id || $mapping['claim'] !== $entry['claim'] || $mapping['status'] !== $entry['status'] || 0 !== $mapping['file'] || ( 1 === count( $entry['sources'] ) ? $entry['sources'][0]['sha256'] : '' ) !== $mapping['pull_hash'] || $selection['operation'] !== $entry['operation'] || $selection['claim'] !== $entry['claim'] || $selection['mapping'] !== $entry['mapping'] || $selection['configuration'] !== $configuration || $selection['review_digest'] !== $fingerprint ) {
			return self::vwv_error( 'recovery_review_changed' );
		}
		self::$vwv_reviewed_step = array(
			'batch'     => $id,
			'index'     => $index,
			'actor'     => $actor,
			'selection' => $selection,
			'session'   => wp_get_session_token(),
			'used'      => false,
		);
		try {
			return VWV_Protection::vwv_step( $id, $actor, 1 );
		} finally {
			self::$vwv_reviewed_step = array();
		}
	}

	/**
	 * Validates retained review history without dropping older evidence.
	 *
	 * @since 1.0.0
	 * @param mixed $history Optional row-local recovery history.
	 * @param array $entry Current full or completed row.
	 * @return bool Whether the complete bounded chain is supported.
	 */
	private static function vwv_recovery_history( $history, array $entry ) {
		if ( ! is_array( $history ) || ! array_is_list( $history ) || ! $history || count( $history ) > 16 || strlen( wp_json_encode( $history ) ) > 16384 ) {
			return false;
		}
		$previous = '';
		$seen     = array();
		foreach ( $history as $review ) {
			if ( ! is_array( $review ) || array_keys( $review ) !== array( 'schema', 'manager', 'reviewed_at', 'operation', 'mapping', 'prior_claim', 'prior_status', 'prior_error', 'successor_claim' ) || 1 !== $review['schema'] || ! is_int( $review['manager'] ) || $review['manager'] < 1 || ! is_int( $review['reviewed_at'] ) || $review['reviewed_at'] < 1 || ( $entry['operation'] ?? null ) !== $review['operation'] || ( $entry['mapping'] ?? null ) !== $review['mapping'] || ! self::vwv_hex( $review['prior_claim'], 64 ) || ! self::vwv_hex( $review['successor_claim'], 64 ) || $review['prior_claim'] === $review['successor_claim'] || ! in_array( $review['prior_status'], array( 'processing', 'uncertain' ), true ) || ! self::vwv_text( $review['prior_error'], 128 ) || ( '' !== $previous && $review['prior_claim'] !== $previous ) ) {
				return false;
			}
			if ( isset( $seen[ $review['successor_claim'] ] ) ) {
				return false;
			}
			$seen[ $review['prior_claim'] ]     = true;
			$seen[ $review['successor_claim'] ] = true;
			$previous                           = $review['successor_claim'];
		}
		return ( $entry['claim'] ?? null ) === $previous && 'pending' !== ( $entry['status'] ?? null );
	}

	/**
	 * Returns actual retained row progress to the authorized batch subject.
	 *
	 * @since 1.0.0
	 * @param string $id          Immutable batch digest.
	 * @param int    $actor       Actual subject or verified job owner.
	 * @param string $root        Optional exact configured root.
	 * @param bool   $local_apply Require current ordinary local batch authority before queueing.
	 * @return array|WP_Error Safe progress without source paths.
	 */
	public static function vwv_status( $id, $actor, string $root = '', bool $local_apply = false ) {
		$batch = self::vwv_batch( $id, $actor, 'status', $root, $local_apply );
		if ( is_wp_error( $batch ) ) {
			return $batch;
		}
		$result = array(
			'id'         => $id,
			'total'      => count( $batch['rows'] ),
			'complete'   => 0,
			'review'     => 0,
			'error'      => 0,
			'pending'    => 0,
			'uncertain'  => 0,
			'processing' => 0,
			'rows'       => array(),
		);
		foreach ( $batch['rows'] as $entry ) {
			if ( $local_apply && in_array( $entry['status'], array( 'processing', 'uncertain' ), true ) ) {
				return self::vwv_error( 'batch_review' );
			}
			if ( $local_apply && 'pending' === $entry['status'] ) {
				foreach ( $entry['sources'] as $source ) {
					if ( 0 !== ( $source['attachment'] ?? null ) ) {
						return self::vwv_error( 'source_type' );
					}
				}
			}
			++$result[ $entry['status'] ];
			$result['rows'][] = array_intersect_key( $entry, array_flip( array( 'number', 'key', 'status', 'error', 'file', 'review' ) ) );
		}
		$result['terminal'] = 0 === $result['pending'] + $result['uncertain'] + $result['processing'];
		if ( isset( $batch['storage'] ) ) {
			$result['compacted'] = true; }
		return $result;
	}

	/**
	 * Prunes only old terminal batch receipts under current native retention settings.
	 *
	 * @since 1.0.0
	 * @param int $actor Current manager or main-verified maintenance owner.
	 * @param int $limit Maximum terminal batch records removed.
	 * @return array|WP_Error Actual removal count or failure.
	 */
	public static function vwv_prune( $actor, $limit = 20 ) {
		$context = self::vwv_authority( 'prune', $actor, '' );
		$days    = VWV_Store::vwv_settings()['retention_days'];
		if ( is_wp_error( $context ) || ! user_can( $actor, 'manage_vwv' ) || ! is_int( $limit ) || 1 > $limit || 20 < $limit || ! is_int( $days ) || 0 > $days || 3650 < $days ) {
			return self::vwv_error( 'retention' );
		}
		if ( 0 === $days ) {
			return array( 'pruned' => 0 ); }
		$before  = VWV_Admission::vwv_read();
		$imports = is_wp_error( $before ) ? $before : self::vwv_state( $before );
		if ( is_wp_error( $imports ) ) {
			return $imports; }
		$references = self::vwv_retained_batches( $before );
		if ( is_wp_error( $references ) ) {
			return $references; }
		$cutoff   = time() - $days * DAY_IN_SECONDS;
		$deadline = microtime( true ) + 20;
		$remove   = array();
		foreach ( $imports['batches'] as $id => $batch ) {
			if ( count( $remove ) >= $limit || microtime( true ) > $deadline ) {
				break; }
			if ( ! isset( $references[ $id ] ) && 0 < $batch['terminal'] && $batch['terminal'] < $cutoff && self::vwv_retention_proof( $id, $batch, $imports, $actor, $deadline ) ) {
				$remove[ $id ] = self::vwv_digest( $batch );
			}
		}
		if ( ! $remove ) {
			return array( 'pruned' => 0 ); }
		$changed = VWV_Admission::vwv_change(
			static function ( $state ) use ( $before, $remove, $cutoff, $days, $imports ) {
				foreach ( array( 'protection', 'jobs', 'source_runtime', 'remote_runtime' ) as $namespace ) {
					if ( ( $state[ $namespace ] ?? null ) !== ( $before[ $namespace ] ?? null ) ) {
						return self::vwv_error( 'retention_changed' ); }
				}
				if ( VWV_Store::vwv_settings()['retention_days'] !== $days ) {
					return self::vwv_error( 'retention_changed' ); }
				$current = self::vwv_state( $state );
				if ( is_wp_error( $current ) ) {
					return $current; }
				foreach ( $remove as $id => $fingerprint ) {
					$batch = $current['batches'][ $id ] ?? null;
					if ( ! is_array( $batch ) || self::vwv_digest( $batch ) !== $fingerprint || $batch['terminal'] < 1 || $batch['terminal'] >= $cutoff ) {
						return self::vwv_error( 'retention_changed' ); }
					foreach ( $batch['rows'] as $row ) {
						if ( ( $current['mappings'][ $row['mapping'] ] ?? null ) !== ( $imports['mappings'][ $row['mapping'] ] ?? null ) ) {
							return self::vwv_error( 'retention_changed' ); }
					}
					unset( $current['batches'][ $id ] );
				}
				return self::vwv_next( $state, $current );
			}
		);
		return is_wp_error( $changed ) ? $changed : array( 'pruned' => count( array_diff_key( $remove, $changed['imports']['batches'] ) ) );
	}

	/**
	 * Reads an owned batch and rechecks the current root revision for execution.
	 *
	 * @since 1.0.0
	 * @param string     $id               Immutable batch digest.
	 * @param int        $actor            Actual subject or verified job owner.
	 * @param string     $operation        Requested native bridge operation.
	 * @param string     $root             Optional exact configured root.
	 * @param bool       $local_apply      Compare the prepared local scope during read-only admission.
	 * @param array|null $verified_context Receives the source context used to admit the batch.
	 * @return array|WP_Error Authorized current batch or failure.
	 */
	private static function vwv_batch( $id, $actor, $operation, string $root = '', bool $local_apply = false, ?array &$verified_context = null ) {
		if ( ! self::vwv_hex( $id, 64 ) ) {
			return self::vwv_error( 'batch' );
		}
		$state   = VWV_Admission::vwv_read();
		$imports = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $imports ) || ! isset( $imports['batches'][ $id ] ) ) {
			return self::vwv_error( 'batch' );
		}
		$batch = $imports['batches'][ $id ];
		if ( '' !== $root && $root !== $batch['root'] ) {
			return self::vwv_error( 'batch_permission_or_revision' );
		}
		$context = self::vwv_authority( $operation, $actor, $batch['root'] );
		if ( is_wp_error( $context ) || $actor !== $batch['actor'] || ( $local_apply && false !== ( $context['external'] ?? null ) ) || ( ( 'status' !== $operation || $local_apply ) && ( $context['revision'] !== $batch['revision'] || self::vwv_root_fingerprint( $context ) !== $batch['root_fingerprint'] ) ) ) {
			return self::vwv_error( 'batch_permission_or_revision' );
		}
		$verified_context = $context;
		return $batch;
	}

	/**
	 * Validates transferable native policy descriptors without inventing audience rules.
	 *
	 * @since 1.0.0
	 * @param array $row Typed entity row.
	 * @return array|WP_Error Exact policy scopes or review-needed failure.
	 */
	private static function vwv_import_policy( array $row ) {
		if ( ! isset( $row['policy']['file'] ) || count( $row['policy'] ) > 100 ) {
			return self::vwv_error( 'policy' );
		}
		$result = array();
		foreach ( $row['policy'] as $scope => $policy ) {
			if ( ! self::vwv_scope( $scope ) || ! is_array( $policy ) || ! empty( $policy['passwords'] ) ) {
				return self::vwv_error( 'policy' );
			}
			$policy = VWV_Policy::vwv_validate( $policy );
			if ( is_wp_error( $policy ) ) {
				return $policy;
			}
			foreach ( $policy['users'] as $user ) {
				if ( ! get_userdata( $user ) ) {
					return self::vwv_error( 'unknown_recipient' );
				}
			}
			$result[ $scope ] = $policy;
		}
		if ( $result['file']['users'] !== $row['recipients'] ) {
			return self::vwv_error( 'recipient_policy_mismatch' );
		}
		return $result;
	}

	/**
	 * Resolves authorized local or owned media sources and checks actual bytes.
	 *
	 * @since 1.0.0
	 * @param array $row Typed entity row.
	 * @param array $context Main-verified current root configuration.
	 * @param int   $actor Actual subject or verified job owner.
	 * @param float $deadline Cooperative absolute deadline.
	 * @return array|WP_Error Internal source snapshots or failure.
	 */
	private static function vwv_sources( array $row, array $context, $actor, $deadline ) {
		$result = array();
		foreach ( $row['versions'] as $version ) {
			foreach ( $version['members'] as $member ) {
				$source     = $member['source'];
				$path       = $context['root'] . '/' . ( $source['path'] ?? '' );
				$attachment = 0;
				if ( 'media' === $source['type'] ) {
					$attachment = $source['id'];
					$post       = get_post( $attachment );
					$path       = get_attached_file( $attachment );
					if ( ! $post || 'attachment' !== $post->post_type || ( ! user_can( $actor, 'manage_vwv' ) && $actor !== (int) $post->post_author ) || ! is_string( $path ) ) {
						return self::vwv_error( 'media_owner' );
					}
					$uploads = wp_get_upload_dir();
					$root    = $uploads['basedir'] ?? '';
				} else {
					$root = $context['root'];
				}
				$contained = VWV_Vault::vwv_contained( $path, $root );
				$actual    = realpath( $path );
				if ( is_wp_error( $contained ) || false === $contained || false === $actual || strtolower( wp_normalize_path( $actual ) ) !== strtolower( wp_normalize_path( $path ) ) || ! is_file( $path ) || is_link( $path ) ) {
					return self::vwv_error( 'source_containment' );
				}
				$settings = VWV_Store::vwv_settings();
				if ( ! is_int( $settings['max_upload_mb'] ) || 1 > $settings['max_upload_mb'] || 2048 < $settings['max_upload_mb'] || ! is_string( $settings['allowed_extensions'] ) || 4096 < strlen( $settings['allowed_extensions'] ) ) {
					return self::vwv_error( 'source_configuration' );
				}
				$extension = strtolower( pathinfo( $member['name'], PATHINFO_EXTENSION ) );
				$allowed   = is_string( $settings['allowed_extensions'] ) ? array_map( 'trim', explode( ',', $settings['allowed_extensions'] ) ) : array();
				$denied    = array( 'php', 'phtml', 'phar', 'cgi', 'exe', 'bat', 'cmd', 'ps1' );
				if ( ! in_array( $extension, $allowed, true ) || in_array( $extension, $denied, true ) || in_array( strtolower( pathinfo( $path, PATHINFO_EXTENSION ) ), $denied, true ) || $member['size'] > $settings['max_upload_mb'] * 1048576 ) {
					return self::vwv_error( 'source_extension' );
				}
				$type = wp_check_filetype_and_ext( $path, $member['name'] );
				$size = filesize( $path );
				$hash = self::vwv_hash( $path, $member['size'], $deadline );
				if ( $size !== $member['size'] || ( $type['type'] ?? null ) !== $member['mime'] || is_wp_error( $hash ) || ! hash_equals( $member['sha256'], $hash ) ) {
					return self::vwv_error( 'source_integrity' );
				}
				$result[] = array(
					'version'       => $version['key'],
					'member'        => $member['key'],
					'size'          => $size,
					'sha256'        => $hash,
					'identity'      => self::vwv_digest( strtolower( wp_normalize_path( $actual ) ) ),
					'attachment'    => $attachment,
					'absolute_path' => wp_normalize_path( $actual ),
				);
			}
		}
		return $result;
	}

	/**
	 * Fingerprints the trusted root and current native configuration.
	 *
	 * @since 1.0.0
	 * @param array $context Main-verified configuration.
	 * @return string SHA-256 digest.
	 */
	private static function vwv_root_fingerprint( array $context ) {
		$settings = VWV_Store::vwv_settings();
		return self::vwv_digest( array( $context['root'], $context['owner'], $context['revision'], $context['policy'], $settings['allowed_extensions'], $settings['max_upload_mb'] ) );
	}

	/**
	 * Reads the bounded namespace without replacing other Admission state.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission candidate.
	 * @return array|WP_Error Validated import namespace or failure.
	 */
	private static function vwv_state( array $state ) {
		$imports = $state['imports'] ?? array(
			'batches'  => array(),
			'mappings' => array(),
		);
		if ( ! is_array( $imports ) || array_keys( $imports ) !== array( 'batches', 'mappings' ) || ! is_array( $imports['batches'] ) || ! is_array( $imports['mappings'] ) || count( $imports['batches'] ) > 532 || self::vwv_working_count( $imports ) > 20 || count( $imports['batches'] ) - self::vwv_working_count( $imports ) > 512 || strlen( wp_json_encode( $imports ) ) > 16777216 || count( $imports['mappings'] ) > 2000 ) {
			return self::vwv_error( 'state' );
		}
		foreach ( $imports['batches'] as $id => $batch ) {
			if ( ! self::vwv_hex( $id, 64 ) || ! is_array( $batch ) || ! is_int( $batch['actor'] ?? null ) || ! self::vwv_key( $batch['root'] ?? null ) || ! self::vwv_hex( $batch['revision'] ?? null, 32 ) || ! self::vwv_hex( $batch['root_fingerprint'] ?? null, 64 ) || ! is_int( $batch['terminal'] ?? null ) || ! is_array( $batch['rows'] ?? null ) || ! array_is_list( $batch['rows'] ) || count( $batch['rows'] ) > 100 ) {
				return self::vwv_error( 'state' );
			}
			if ( array_key_exists( 'storage', $batch ) ) {
				if ( ! self::vwv_completed( $id, $batch, $imports, $state ) ) {
					return self::vwv_error( 'state' ); }
				continue;
			}
			foreach ( $batch['rows'] as $entry ) {
				if ( is_array( $entry ) && array_key_exists( 'recovery_history', $entry ) && ! self::vwv_recovery_history( $entry['recovery_history'], $entry ) ) {
					return self::vwv_error( 'recovery_history' );
				}
				if ( ! is_array( $entry ) || ! in_array( $entry['status'] ?? null, array( 'pending', 'processing', 'uncertain', 'complete', 'review', 'error' ), true ) || ! is_int( $entry['number'] ?? null ) || ! is_string( $entry['key'] ?? null ) || ! is_string( $entry['error'] ?? null ) || ! is_int( $entry['file'] ?? null ) || ! is_array( $entry['review'] ?? null ) ) {
					return self::vwv_error( 'state' );
				}
				if ( 'error' !== $entry['status'] && ( ! self::vwv_hex( $entry['mapping'] ?? null, 64 ) || ! self::vwv_hex( $entry['operation'] ?? null, 64 ) || ! is_array( $entry['row'] ?? null ) || ! is_array( $entry['row']['versions'] ?? null ) || ! is_array( $entry['row']['package'] ?? null ) || ! is_array( $entry['sources'] ?? null ) || ! is_array( $entry['source_metadata'] ?? null ) || ! is_string( $entry['claim'] ?? null ) || ( 'pending' === $entry['status'] ? '' !== $entry['claim'] : ! self::vwv_hex( $entry['claim'], 64 ) ) ) ) {
					return self::vwv_error( 'state' );
				}
			}
		}
		foreach ( $imports['mappings'] as $id => $mapping ) {
			if ( ! self::vwv_hex( $id, 64 ) || ! is_array( $mapping ) || ! self::vwv_hex( $mapping['operation'] ?? null, 64 ) || ! self::vwv_hex( $mapping['batch'] ?? null, 64 ) || ! self::vwv_hex( $mapping['claim'] ?? null, 64 ) || ! in_array( $mapping['status'] ?? null, array( 'processing', 'uncertain', 'complete', 'review' ), true ) || ! is_int( $mapping['file'] ?? null ) || ! is_string( $mapping['pull_hash'] ?? null ) ) {
				return self::vwv_error( 'state' );
			}
		}
		return $imports;
	}

	/**
	 * Applies only a size-bounded import namespace to the current candidate.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission candidate.
	 * @param array $imports Proposed import namespace.
	 * @return array|WP_Error Next candidate or explicit capacity failure.
	 */
	private static function vwv_next( array $state, array $imports ) {
		if ( count( $imports['mappings'] ) > 2000 || strlen( wp_json_encode( $imports ) ) > 16777216 ) {
			return self::vwv_error( 'state_capacity' );
		}
		$state['imports'] = $imports;
		$valid            = self::vwv_state( $state );
		return is_wp_error( $valid ) ? $valid : $state;
	}

	/**
	 * Checks that no pending, processing or uncertain row remains.
	 *
	 * @since 1.0.0
	 * @param array $batch Retained batch.
	 * @return bool Whether every row has a terminal outcome.
	 */
	private static function vwv_terminal( array $batch ) {
		foreach ( $batch['rows'] as $entry ) {
			if ( ! in_array( $entry['status'], array( 'complete', 'review', 'error' ), true ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Reconciles first and verifies a single claimed native import outcome.
	 *
	 * @since 1.0.0
	 * @param string            $id Immutable batch digest.
	 * @param int               $index Original row index.
	 * @param int               $actor Actual subject or verified job owner.
	 * @param float             $deadline Cooperative absolute deadline.
	 * @param array|object|null $review Manager selection or private live proof.
	 * @param array|null        $admitted First pending Media batch and its already-validated fenced context.
	 * @return array|bool|WP_Error Durable transition or failure.
	 */
	private static function vwv_execute( $id, $index, $actor, $deadline, $review = null, ?array $admitted = null ) {
		$batch = $admitted['batch'] ?? self::vwv_batch( $id, $actor, 'step' );
		if ( is_wp_error( $batch ) ) {
			return $batch;
		}
		$entry = $batch['rows'][ $index ];
		if ( ! in_array( $entry['status'], array( 'pending', 'processing', 'uncertain' ), true ) ) {
			return null === $review ? true : self::vwv_error( 'recovery_review_changed' );
		}
		$context = $admitted['context'] ?? self::vwv_authority( 'step', $actor, $batch['root'] );
		$sources = is_wp_error( $context ) ? $context : self::vwv_sources( $entry['row'], $context, $actor, $deadline );
		if ( is_wp_error( $sources ) ) {
			return $sources;
		}
		$comparison = $sources;
		foreach ( $comparison as &$source ) {
			unset( $source['absolute_path'] );
		}
		unset( $source );
		if ( $comparison !== $entry['sources'] ) {
			return self::vwv_error( 'source_changed' );
		}
		$references = array();
		foreach ( $entry['row']['package'] as $member ) {
			$found = null;
			foreach ( $batch['rows'] as $child ) {
				if ( $child['key'] === $member['file'] ) {
					$found = $child;
					break;
				}
			}
			if ( ! is_array( $found ) || 'complete' !== $found['status'] || 1 > $found['file'] ) {
				return self::vwv_error( 'package_dependency' );
			}
			$references[ $member['file'] ] = $found['file'];
		}
		$fresh   = 'pending' === $entry['status'];
		$claim   = $fresh ? bin2hex( random_bytes( 32 ) ) : $entry['claim'];
		$request = array(
			'batch'           => $id,
			'index'           => $index,
			'operation'       => $entry['operation'],
			'claim'           => $claim,
			'fresh'           => $fresh,
			'actor'           => $actor,
			'root'            => $batch['root'],
			'revision'        => $batch['revision'],
			'row'             => $entry['row'],
			'review'          => $entry['review'],
			'source_metadata' => $entry['source_metadata'],
			'sources'         => $sources,
			'references'      => $references,
			'context'         => $context,
		);
		$state   = VWV_Admission::vwv_read();
		$mapping = is_wp_error( $state ) ? null : ( $state['imports']['mappings'][ $entry['mapping'] ] ?? null );
		if ( $fresh && is_array( $mapping ) && in_array( $mapping['status'], array( 'complete', 'review' ), true ) ) {
			if ( $mapping['operation'] !== $entry['operation'] || is_wp_error( self::vwv_outcome( $mapping['file'], $request, $deadline ) ) ) {
				return self::vwv_error( 'existing_source_changed' );
			}
			return self::vwv_reuse( $id, $index, $entry, $mapping );
		}
		if ( is_array( $review ) ) {
			$configuration = $state['sources']['revision'] ?? null;
			$fingerprint   = self::vwv_digest( array( $id, $index, $batch['root'], $batch['revision'], $batch['root_fingerprint'], $entry, $mapping, $configuration ) );
			if ( $fresh || ! current_user_can( 'manage_vwv' ) || get_current_user_id() !== $actor || $review['operation'] !== $entry['operation'] || $review['claim'] !== $entry['claim'] || $review['mapping'] !== $entry['mapping'] || $review['configuration'] !== $configuration || $review['review_digest'] !== $fingerprint ) {
				return self::vwv_error( 'recovery_review_changed' );
			}
			return VWV_Source_Runtime::vwv_with_import_recovery_review(
				$request,
				$deadline,
				static function ( $proof ) use ( $id, $index, $actor, $deadline ) {
					return self::vwv_execute( $id, $index, $actor, $deadline, $proof );
				}
			);
		}
		if ( $fresh ) {
			$claimed = self::vwv_claim( $id, $index, $entry, $claim );
			if ( is_wp_error( $claimed ) ) {
				return $claimed;
			}
		}
		try {
			$outcome = is_object( $review ) ? VWV_Source_Runtime::vwv_reconcile( $request, $review ) : call_user_func( self::$vwv_reconcile, $request );
			if ( is_object( $review ) && is_wp_error( $outcome ) ) {
				return $outcome;
			}
			if ( is_int( $outcome ) && 0 < $outcome ) {
				$proof = self::vwv_outcome( $outcome, $request, $deadline );
				return is_wp_error( $proof ) ? self::vwv_finish( $id, $index, $claim, 'uncertain', 0, $proof->get_error_code() ) : self::vwv_finish( $id, $index, $claim, $entry['review'] ? 'review' : 'complete', $outcome, '' );
			}
			if ( ! is_array( $outcome ) || true !== ( $outcome['absent'] ?? null ) || true !== ( $outcome['quiescent'] ?? null ) || ( $outcome['claim'] ?? null ) !== $claim ) {
				return self::vwv_finish( $id, $index, $claim, 'uncertain', 0, 'vwv_import_unknown_effect' );
			}
			if ( ! $fresh ) {
				$next           = bin2hex( random_bytes( 32 ) );
				$entry['claim'] = $claim;
				$rotated        = self::vwv_claim( $id, $index, $entry, $next, is_object( $review ) ? $review : null, $request );
				if ( is_wp_error( $rotated ) ) {
					return $rotated;
				}
				if ( is_object( $review ) ) {
					$verified = VWV_Source_Runtime::vwv_import_recovery_rotated( $review, $rotated, $next );
					if ( is_wp_error( $verified ) ) {
						return $verified;
					}
				}
				$claim            = $next;
				$request['claim'] = $claim;
			}
			$current_context = null;
			$current         = self::vwv_batch( $id, $actor, 'step', verified_context: $current_context );
			// The native Media bridge resolves step and apply through the same fresh fenced context.
			$context = 'media' === $batch['root'] && array( 'VWV_Source_Runtime', 'vwv_import_context' ) === self::$vwv_context && is_array( $current_context )
				? $current_context
				: self::vwv_authority( 'apply', $actor, $batch['root'] );
			$again   = is_wp_error( $context ) ? $context : self::vwv_sources( $entry['row'], $context, $actor, $deadline );
			if ( is_wp_error( $current ) || is_wp_error( $context ) || is_wp_error( $again ) || $again !== $sources || $context['revision'] !== $batch['revision'] || self::vwv_root_fingerprint( $context ) !== $batch['root_fingerprint'] || microtime( true ) > $deadline ) {
				return self::vwv_finish( $id, $index, $claim, 'uncertain', 0, 'vwv_import_apply_changed' );
			}
			$request['context'] = $context;
			if ( is_object( $review ) || array( 'VWV_Source_Runtime', 'vwv_apply' ) === self::$vwv_apply ) {
				$outcome = VWV_Source_Runtime::vwv_apply( $request, is_object( $review ) ? $review : null, $deadline );
			} else {
				$outcome = call_user_func( self::$vwv_apply, $request );
			}
			$proof = is_wp_error( $outcome ) && self::vwv_key( $outcome->get_error_code() ) ? $outcome : self::vwv_outcome( $outcome, $request, $deadline );
			if ( is_wp_error( $proof ) ) {
				return self::vwv_finish( $id, $index, $claim, 'uncertain', 0, $proof->get_error_code() );
			}
			return self::vwv_finish( $id, $index, $claim, $entry['review'] ? 'review' : 'complete', $outcome, '' );
		} catch ( Throwable $exception ) {
			return self::vwv_finish( $id, $index, $claim, 'uncertain', 0, 'vwv_import_bridge_exception' );
		}
	}

	/**
	 * Atomically reserves a source identity without performing external effects.
	 *
	 * @since 1.0.0
	 * @param string      $id Immutable batch digest.
	 * @param int         $index Original row index.
	 * @param array       $expected Exact previous row claim.
	 * @param string      $claim New random execution identity.
	 * @param object|null $review Optional one-use exact-prior review.
	 * @param array|null  $request Original nonfresh callback request.
	 * @return array|WP_Error Durable Admission candidate or conflict.
	 */
	private static function vwv_claim( $id, $index, array $expected, $claim, ?object $review = null, ?array $request = null ) {
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $index, $expected, $claim, $review, $request ) {
				$history = null;
				if ( null !== $review ) {
					if ( null === $request ) {
						return self::vwv_error( 'recovery_conflict' );
					}
					$history = VWV_Source_Runtime::vwv_import_recovery_claim( $review, $state, $request, $claim );
					if ( is_wp_error( $history ) ) {
						return $history;
					}
				}
				$imports = self::vwv_state( $state );
				if ( is_wp_error( $imports ) || ! isset( $imports['batches'][ $id ]['rows'][ $index ] ) ) {
					return self::vwv_error( 'claim' );
				}
				$entry = $imports['batches'][ $id ]['rows'][ $index ];
				if ( $entry['claim'] !== $expected['claim'] || $entry['operation'] !== $expected['operation'] || ! in_array( $entry['status'], array( 'pending', 'processing', 'uncertain' ), true ) ) {
					return self::vwv_error( 'claim_changed' );
				}
				$mapping = $imports['mappings'][ $entry['mapping'] ] ?? null;
				if ( null !== $mapping && ( $mapping['operation'] !== $entry['operation'] || $mapping['batch'] !== $id || $mapping['claim'] !== $expected['claim'] ) ) {
					return self::vwv_error( 'source_already_claimed_or_changed' );
				}
				if ( null !== $history ) {
					$entry['recovery_history']   = $entry['recovery_history'] ?? array();
					$entry['recovery_history'][] = $history;
				} elseif ( isset( $entry['recovery_history'] ) ) {
					return self::vwv_error( 'recovery_review_required' );
				}
				$entry['claim']                              = $claim;
				$entry['status']                             = 'processing';
				$entry['error']                              = '';
				$imports['batches'][ $id ]['rows'][ $index ] = $entry;
				$imports['mappings'][ $entry['mapping'] ]    = array(
					'operation' => $entry['operation'],
					'batch'     => $id,
					'claim'     => $claim,
					'status'    => 'processing',
					'file'      => 0,
					'pull_hash' => 1 === count( $entry['sources'] ) ? $entry['sources'][0]['sha256'] : '',
				);
				return self::vwv_next( $state, $imports );
			}
		);
	}

	/**
	 * Settles only a matching current claim while preserving uncertain effects.
	 *
	 * @since 1.0.0
	 * @param string $id Immutable batch digest.
	 * @param int    $index Original row index.
	 * @param string $claim Exact execution identity.
	 * @param string $status Verified terminal or uncertain status.
	 * @param int    $file Actually verified native file ID, or zero.
	 * @param string $error Safe bounded diagnostic code.
	 * @return array|WP_Error Durable Admission candidate or conflict.
	 */
	private static function vwv_finish( $id, $index, $claim, $status, $file, $error ) {
		$now = time();
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $index, $claim, $status, $file, $error, $now ) {
				$imports = self::vwv_state( $state );
				if ( is_wp_error( $imports ) || ! isset( $imports['batches'][ $id ]['rows'][ $index ] ) ) {
					return self::vwv_error( 'claim' );
				}
				$entry   = $imports['batches'][ $id ]['rows'][ $index ];
				$mapping = $imports['mappings'][ $entry['mapping'] ] ?? null;
				if ( $entry['claim'] !== $claim || ! is_array( $mapping ) || $mapping['claim'] !== $claim || $mapping['operation'] !== $entry['operation'] || ! in_array( $entry['status'], array( 'processing', 'uncertain' ), true ) ) {
					return self::vwv_error( 'claim_changed' );
				}
				$entry['status']                             = $status;
				$entry['file']                               = $file;
				$entry['error']                              = $error;
				$mapping['status']                           = $status;
				$mapping['file']                             = $file;
				$imports['batches'][ $id ]['rows'][ $index ] = $entry;
				$imports['mappings'][ $entry['mapping'] ]    = $mapping;
				if ( self::vwv_terminal( $imports['batches'][ $id ] ) ) {
					$imports['batches'][ $id ]['terminal'] = $now;
				}
				return self::vwv_next( $state, $imports );
			}
		);
	}

	/**
	 * Verifies native immutable records, all version bytes and current restrictive policy.
	 *
	 * @since 1.0.0
	 * @param mixed $id Claimed native file ID; booleans and plans are rejected.
	 * @param array $request Trusted execution request.
	 * @param float $deadline Cooperative absolute deadline.
	 * @return bool|WP_Error Strict true only for a fully verified native outcome.
	 */
	private static function vwv_outcome( $id, array $request, $deadline ) {
		if ( ! is_int( $id ) || 1 > $id ) {
			return self::vwv_error( 'unproved_effect' );
		}
		$record = VWV_Store::vwv_record( $id );
		if ( ! is_array( $record ) ) {
			return self::vwv_error( 'unproved_record' );
		}
		$row               = $request['row'];
		$receipt           = is_array( $record ) ? ( $record['integration']['import'] ?? null ) : null;
		$expected_metadata = array( $request['operation'], $request['revision'], $request['review'], $request['source_metadata'], $row['owner'], $row['title'], $row['description'], $row['fields'], $request['review'] ? 'pending' : 'protected' );
		$actual_metadata   = array( $receipt['operation'] ?? null, $receipt['revision'] ?? null, $receipt['review'] ?? null, $receipt['source_metadata'] ?? null, $record['owner'] ?? null, $record['title'] ?? null, $record['description'] ?? null, $record['fields'] ?? array(), $record['status'] ?? null );
		if ( ! is_array( $record ) || ! is_array( $receipt ) || $expected_metadata !== $actual_metadata || ! is_array( $receipt['versions'] ?? null ) || ! is_array( $receipt['members'] ?? null ) || 'private' !== get_post_status( $id ) || ! self::vwv_owned( $record, $request['actor'] ) ) {
			return self::vwv_error( 'unproved_record' );
		}
		if ( count( $record['versions'] ?? array() ) !== count( $row['versions'] ) || count( $receipt['versions'] ) !== count( $row['versions'] ) || count( array_unique( $receipt['versions'], SORT_REGULAR ) ) !== count( $row['versions'] ) || count( $receipt['members'] ) !== count( $row['versions'] ) ) {
			return self::vwv_error( 'unproved_versions' );
		}
		foreach ( $row['versions'] as $version ) {
			$key     = $receipt['versions'][ $version['key'] ] ?? null;
			$native  = is_string( $key ) ? ( $record['versions'][ $key ] ?? null ) : null;
			$members = $receipt['members'][ $version['key'] ] ?? null;
			if ( ! self::vwv_hex( $key, 24 ) || ! is_array( $native ) || ! is_array( $members ) || count( $members ) !== count( $version['members'] ) || count( array_unique( $members, SORT_REGULAR ) ) !== count( $version['members'] ) || count( $native['members'] ?? array() ) !== count( $version['members'] ) || ( $native['id'] ?? null ) !== $key || ( $native['created'] ?? null ) !== $version['created'] || ( $native['notes'] ?? null ) !== $version['notes'] ) {
				return self::vwv_error( 'unproved_versions' );
			}
			foreach ( $version['members'] as $member ) {
				$target = $members[ $member['key'] ] ?? null;
				$found  = null;
				foreach ( $native['members'] as $candidate ) {
					if ( ( $candidate['id'] ?? null ) === $target ) {
						$found = $candidate;
						break;
					}
				}
				if ( ! is_array( $found ) || ! VWV_Vault::vwv_valid_member( $found ) || ! str_starts_with( $found['path'], $key . '/' ) || $found['size'] !== $member['size'] || $found['name'] !== $member['name'] || $found['mime'] !== $member['mime'] || $found['sha256'] !== $member['sha256'] ) {
					return self::vwv_error( 'unproved_member' );
				}
				if ( 'protected' === $record['status'] ) {
					$identity = VWV_File_Runtime::vwv_identity( $id, $key, $found['id'] );
					if ( ! is_array( $identity ) || $identity['sha256'] !== $found['sha256'] || $identity['size'] !== $found['size'] ) {
						return self::vwv_error( 'unproved_bytes' );
					}
					continue;
				}
				$path   = VWV_Vault::vwv_root() . '/' . $found['path'];
				$actual = VWV_Vault::vwv_contained( $path, VWV_Vault::vwv_root() );
				$hash   = self::vwv_hash( $path, $found['size'], $deadline );
				if ( true !== $actual || strtolower( wp_normalize_path( realpath( $path ) ) ) !== strtolower( wp_normalize_path( $path ) ) || is_wp_error( $hash ) || ! hash_equals( $found['sha256'], $hash ) ) {
					return self::vwv_error( 'unproved_bytes' );
				}
			}
		}
		$expected_current = '' === $row['current'] ? '' : ( $receipt['versions'][ $row['current'] ] ?? null );
		if ( ( $record['current'] ?? '' ) !== $expected_current ) {
			return self::vwv_error( 'unproved_current' );
		}
		$expected = $row['package'];
		foreach ( $expected as &$member ) {
			$child         = $request['references'][ $member['file'] ] ?? null;
			$child_record  = is_int( $child ) ? VWV_Store::vwv_record( $child ) : null;
			$child_receipt = is_array( $child_record ) ? ( $child_record['integration']['import'] ?? null ) : null;
			if ( ! is_array( $child_receipt ) ) {
				return self::vwv_error( 'unproved_package' );
			}
			$member['file'] = $child;
			$source_version = $member['version'];
			if ( '' === $source_version && '' !== $member['member'] ) {
				$source_version = array_search( $child_record['current'] ?? null, $child_receipt['versions'], true );
				if ( ! is_string( $source_version ) ) {
					return self::vwv_error( 'unproved_package' );
				}
			}
			$member['version'] = '' === $member['version'] ? '' : ( $child_receipt['versions'][ $source_version ] ?? null );
			$member['member']  = '' === $member['member'] ? '' : ( $child_receipt['members'][ $source_version ][ $member['member'] ] ?? null );
		}
		unset( $member );
		$definition = array(
			'schema'   => 1,
			'revision' => substr( $request['operation'], 0, 32 ),
			'members'  => $expected,
		);
		if ( $expected && ( ! class_exists( 'VWV_Packages' ) || is_wp_error( VWV_Packages::vwv_validate( $definition ) ) || ( $record['integration']['package'] ?? null ) !== $definition ) ) {
			return self::vwv_error( 'unproved_package' );
		}
		$state   = VWV_Admission::vwv_read();
		$context = self::vwv_authority( 'verify', $request['actor'], $request['root'] );
		$sources = is_wp_error( $context ) ? $context : self::vwv_sources( $row, $context, $request['actor'], $deadline );
		if ( is_wp_error( $state ) || is_wp_error( $context ) || is_wp_error( $sources ) || $sources !== $request['sources'] || $context['revision'] !== $request['revision'] || self::vwv_root_fingerprint( $context ) !== self::vwv_root_fingerprint( $request['context'] ) || ! is_array( $state['policies'][ $id ] ?? null ) || VWV_Policy::vwv_validate( $state['policies'][ $id ] ) !== $row['policy']['file'] || microtime( true ) > $deadline ) {
			return self::vwv_error( 'unproved_policy_or_source' );
		}
		return true;
	}

	/**
	 * Reuses only an independently verified native outcome after terminal pruning.
	 *
	 * @since 1.0.0
	 * @param string $id Current immutable batch digest.
	 * @param int    $index Original row index.
	 * @param array  $expected Expected pending row.
	 * @param array  $mapping Retained immutable native outcome identity.
	 * @return array|WP_Error Durable candidate or conflict.
	 */
	private static function vwv_reuse( $id, $index, array $expected, array $mapping ) {
		$now = time();
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $index, $expected, $mapping, $now ) {
				$imports = self::vwv_state( $state );
				if ( is_wp_error( $imports ) || ( $imports['mappings'][ $expected['mapping'] ] ?? null ) !== $mapping || ! isset( $imports['batches'][ $id ]['rows'][ $index ] ) ) {
					return self::vwv_error( 'mapping_changed' );
				}
				$entry = $imports['batches'][ $id ]['rows'][ $index ];
				if ( 'pending' !== $entry['status'] || $entry['operation'] !== $mapping['operation'] || '' !== $entry['claim'] ) {
					return self::vwv_error( 'mapping_changed' );
				}
				$entry['status']                             = $mapping['status'];
				$entry['file']                               = $mapping['file'];
				$entry['claim']                              = $mapping['claim'];
				$imports['batches'][ $id ]['rows'][ $index ] = $entry;
				if ( self::vwv_terminal( $imports['batches'][ $id ] ) ) {
					$imports['batches'][ $id ]['terminal'] = $now;
				}
				return self::vwv_next( $state, $imports );
			}
		);
	}

	/**
	 * Rechecks actual copied bytes before skipping a previously pulled path.
	 *
	 * @since 1.0.0
	 * @param array  $mapping Retained immutable identity.
	 * @param string $hash Current original source digest.
	 * @param int    $actor Actual current subject.
	 * @param float  $deadline Cooperative absolute deadline.
	 * @return bool Whether the existing private native copy remains intact.
	 */
	private static function vwv_existing_pull( array $mapping, $hash, $actor, $deadline ) {
		$record = VWV_Store::vwv_record( $mapping['file'] );
		if ( ! is_array( $record ) || ! self::vwv_owned( $record, $actor ) || 'private' !== get_post_status( $mapping['file'] ) || ( $record['integration']['import']['operation'] ?? null ) !== $mapping['operation'] || ! in_array( $record['status'] ?? null, array( 'protected', 'pending' ), true ) || ! is_array( $record['versions'] ?? null ) || 1 !== count( $record['versions'] ) || ! isset( $record['versions'][ $record['current'] ?? '' ] ) ) {
			return false;
		}
		$version = $record['versions'][ $record['current'] ];
		if ( ! is_array( $version['members'] ?? null ) || 1 !== count( $version['members'] ) ) {
			return false;
		}
		$member = reset( $version['members'] );
		if ( ! VWV_Vault::vwv_valid_member( $member ) || $member['sha256'] !== $hash || ! str_starts_with( $member['path'], $record['current'] . '/' ) ) {
			return false;
		}
		if ( 'protected' === $record['status'] ) {
			$identity = VWV_File_Runtime::vwv_identity( $mapping['file'], $record['current'], $member['id'] );
			return is_array( $identity ) && $identity['sha256'] === $hash && $identity['size'] === $member['size'];
		}
		$path   = VWV_Vault::vwv_root() . '/' . $member['path'];
		$actual = realpath( $path );
		$root   = realpath( VWV_Vault::vwv_root() );
		$read   = self::vwv_hash( $path, $member['size'], $deadline );
		return false !== $root && false !== $actual && VWV_Vault::vwv_contained( $path, VWV_Vault::vwv_root() ) && strtolower( wp_normalize_path( $actual ) ) === strtolower( wp_normalize_path( $root ) . '/' . $member['path'] ) && ! is_wp_error( $read ) && hash_equals( $hash, $read );
	}

	/**
	 * Returns a translated safe error without source or credential disclosure.
	 *
	 * @since 1.0.0
	 * @param string $code Stable diagnostic suffix.
	 * @return WP_Error Safe failure.
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_import_' . $code, __( 'The transfer needs attention. Check its row report, current source scope and permissions before retrying.', 'vaultweave' ) );
	}
	/**
	 * Returns validated working and completed counts without granting authority.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission snapshot.
	 * @return array|WP_Error Bounded namespace counts or corruption.
	 */
	public static function vwv_capacity( array $state ) {
		$imports = self::vwv_state( $state );
		if ( is_wp_error( $imports ) ) {
			return $imports;
		}
		$working = self::vwv_working_count( $imports );
		return array(
			'working'   => $working,
			'completed' => count( $imports['batches'] ) - $working,
			'mappings'  => count( $imports['mappings'] ),
		);
	}

	/**
	 * Counts executable workspaces while retaining separate completion receipts.
	 *
	 * @since 1.0.0
	 * @param array $imports Validated import namespace.
	 * @return int Number of full workspaces.
	 */
	private static function vwv_working_count( array $imports ) {
		return count(
			array_filter(
				$imports['batches'],
				static function ( $batch ) {
					return ! is_array( $batch ) || ! array_key_exists( 'storage', $batch );
				}
			)
		);
	}

	/**
	 * Validates the finite nonexecutable completion shape and retained references.
	 *
	 * @since 1.0.0
	 * @param string $id Original immutable batch ID.
	 * @param array  $batch Proposed completion receipt.
	 * @param array  $imports Current namespace including immutable mappings.
	 * @param array  $state Current pure Admission candidate.
	 * @return bool Whether every required identity remains represented.
	 */
	private static function vwv_completed( $id, array $batch, array $imports, array $state ) {
		if ( array_diff( array_keys( $batch ), array( 'actor', 'root', 'revision', 'root_fingerprint', 'created', 'terminal', 'rows', 'storage', 'full_sha256' ) ) || 'completed-v1' !== ( $batch['storage'] ?? null ) || ! self::vwv_hex( $batch['full_sha256'] ?? null, 64 ) || ! is_int( $batch['created'] ?? null ) || $batch['created'] < 1 || $batch['terminal'] < 1 || ! $batch['rows'] ) {
			return false;
		}
		if ( ! is_array( $state['protection']['entries'] ?? null ) || count( $state['protection']['entries'] ) > 512 ) {
			return false; }
		$references = array_filter(
			$state['protection']['entries'] ?? array(),
			static function ( $entry ) use ( $id ) {
				return is_array( $entry ) && is_array( $entry['batches'] ?? null ) && in_array( $id, $entry['batches'], true );
			}
		);
		if ( 1 !== count( $references ) ) {
			return false;
		}
		$reference = reset( $references );
		if ( ( $reference['selector'] ?? null ) !== $batch['root'] || ( $reference['revision'] ?? null ) !== $batch['revision'] || ! in_array( $reference['status'] ?? null, array( 'protected', 'unprotected' ), true ) ) {
			return false;
		}
		if ( ! is_array( $reference['maps'] ?? null ) || ! is_array( $reference['members'] ?? null ) ) {
			return false; }
		$paths = array();
		foreach ( $batch['rows'] as $row ) {
			if ( is_array( $row ) && array_key_exists( 'recovery_history', $row ) && ! self::vwv_recovery_history( $row['recovery_history'], $row ) ) {
				return false;
			}
			if ( ! is_array( $row ) || array_diff( array_keys( $row ), array( 'number', 'key', 'status', 'error', 'file', 'claim', 'review', 'mapping', 'operation', 'row', 'source_metadata', 'recovery_history', 'row_sha256', 'sources_sha256', 'native' ) ) || 'complete' !== ( $row['status'] ?? null ) || '' !== ( $row['error'] ?? null ) || array() !== ( $row['review'] ?? null ) || ! is_int( $row['number'] ?? null ) || $row['number'] < 1 || ! self::vwv_key( $row['key'] ?? null ) || ! is_int( $row['file'] ?? null ) || $row['file'] < 1 || ! self::vwv_hex( $row['claim'] ?? null, 64 ) || ! self::vwv_hex( $row['mapping'] ?? null, 64 ) || ! self::vwv_hex( $row['operation'] ?? null, 64 ) || ! self::vwv_hex( $row['row_sha256'] ?? null, 64 ) || ! self::vwv_hex( $row['sources_sha256'] ?? null, 64 ) || ! is_array( $row['source_metadata'] ?? null ) || ! is_array( $row['row'] ?? null ) || array_keys( $row['row'] ) !== array( 'owner', 'versions' ) || ! is_int( $row['row']['owner'] ) || $row['row']['owner'] < 1 || ! is_array( $row['row']['versions'] ) || ! array_is_list( $row['row']['versions'] ) || ! $row['row']['versions'] || count( $row['row']['versions'] ) > 20 ) {
				return false;
			}
			$mapping = $imports['mappings'][ $row['mapping'] ] ?? null;
			if ( ! is_array( $mapping ) || ( $mapping['batch'] ?? null ) !== $id || ( $mapping['operation'] ?? null ) !== $row['operation'] || ( $mapping['claim'] ?? null ) !== $row['claim'] || ( $mapping['file'] ?? null ) !== $row['file'] || 'complete' !== ( $mapping['status'] ?? null ) || ! is_array( $row['native'] ?? null ) || array_keys( $row['native'] ) !== array( 'receipt_sha256', 'record_sha256', 'versions', 'members' ) || ! self::vwv_hex( $row['native']['receipt_sha256'], 64 ) || ! self::vwv_hex( $row['native']['record_sha256'], 64 ) || ! is_array( $row['native']['versions'] ) || ! is_array( $row['native']['members'] ) ) {
				return false;
			}
			$version_keys = array_column( $row['row']['versions'], 'key' );
			if ( array_keys( $row['native']['versions'] ) !== $version_keys || array_keys( $row['native']['members'] ) !== $version_keys ) {
				return false; }
			foreach ( $row['row']['versions'] as $version ) {
				if ( ! is_array( $version ) || array_keys( $version ) !== array( 'key', 'members' ) || ! self::vwv_hex( $version['key'], 24 ) || ! self::vwv_hex( $row['native']['versions'][ $version['key'] ] ?? null, 24 ) || ! is_array( $version['members'] ) || ! array_is_list( $version['members'] ) || ! $version['members'] || count( $version['members'] ) > 100 ) {
					return false;
				}
				if ( ! is_array( $row['native']['members'][ $version['key'] ] ?? null ) || array_keys( $row['native']['members'][ $version['key'] ] ) !== array_column( $version['members'], 'key' ) ) {
					return false; }
				foreach ( $version['members'] as $member ) {
					if ( ! is_array( $member ) || array_keys( $member ) !== array( 'key', 'sha256', 'size', 'source' ) || ! self::vwv_hex( $member['key'], 24 ) || ! self::vwv_hex( $member['sha256'], 64 ) || ! is_int( $member['size'] ) || $member['size'] < 0 || $member['size'] > 67108864 || ! is_array( $member['source'] ) || array_keys( $member['source'] ) !== array( 'path' ) || ! self::vwv_relative( $member['source']['path'] ) || isset( $paths[ $member['source']['path'] ] ) || ! self::vwv_hex( $row['native']['members'][ $version['key'] ][ $member['key'] ] ?? null, 24 ) ) {
						return false;
					}
					$path = $member['source']['path'];
					$map  = array(
						'file'    => $row['file'],
						'version' => $row['native']['versions'][ $version['key'] ],
						'member'  => $row['native']['members'][ $version['key'] ][ $member['key'] ],
						'sha256'  => $member['sha256'],
						'size'    => $member['size'],
					);
					if ( ( $reference['maps'][ $path ] ?? null ) !== $map ) {
						return false;
					}
					$paths[ $path ] = true;
				}
			}
		}
		return count( $paths ) <= 100 && count( $paths ) === count( $reference['maps'] ?? array() ) && count( $paths ) === count( $reference['members'] ?? array() );
	}

	/**
	 * Replaces completed instructions with their exact immutable native evidence.
	 *
	 * @since 1.0.0
	 * @param array $batch Independently verified full batch.
	 * @param array $proof Current Protection native evidence.
	 * @return array Completed projection; never executable source instructions.
	 */
	private static function vwv_projection( array $batch, array $proof ) {
		$completed                = $batch;
		$completed['storage']     = 'completed-v1';
		$completed['full_sha256'] = self::vwv_digest( $batch );
		foreach ( $batch['rows'] as $index => $row ) {
			$versions = array();
			foreach ( $row['row']['versions'] as $version ) {
				$members = array();
				foreach ( $version['members'] as $member ) {
					$members[] = array(
						'key'    => $member['key'],
						'sha256' => $member['sha256'],
						'size'   => $member['size'],
						'source' => array( 'path' => $member['source']['path'] ),
					);
				}
				$versions[] = array(
					'key'     => $version['key'],
					'members' => $members,
				);
			}
			$projected                   = array_intersect_key( $row, array_flip( array( 'number', 'key', 'status', 'error', 'file', 'claim', 'review', 'mapping', 'operation', 'source_metadata', 'recovery_history' ) ) );
			$projected['row']            = array(
				'owner'    => $row['row']['owner'],
				'versions' => $versions,
			);
			$projected['row_sha256']     = self::vwv_digest( $row['row'] );
			$projected['sources_sha256'] = self::vwv_digest( $row['sources'] );
			$projected['native']         = $proof['native'][ $row['file'] ];
			$completed['rows'][ $index ] = $projected;
		}
		return $completed;
	}

	/**
	 * Makes one workspace available only within the real enclosing source effect.
	 *
	 * @since 1.0.0
	 * @param string $id New immutable batch ID.
	 * @param int    $actor Actual subject or exact current job owner.
	 * @param string $root Approved root selector.
	 * @param array  $context Fresh approved source configuration.
	 * @param float  $deadline Existing cooperative absolute deadline.
	 * @return true|WP_Error Room available or preserved capacity/conflict error.
	 */
	private static function vwv_make_room( $id, $actor, $root, array $context, $deadline ) {
		$state   = VWV_Admission::vwv_read();
		$imports = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $imports ) || isset( $imports['batches'][ $id ] ) || self::vwv_working_count( $imports ) < 20 ) {
			return is_wp_error( $imports ) ? $imports : true;
		}
		$held = VWV_Source_Runtime::vwv_compaction_fence( $actor, $root );
		if ( is_wp_error( $held ) || count( $imports['batches'] ) - self::vwv_working_count( $imports ) >= 512 ) {
			return self::vwv_error( 'batch_capacity' );
		}
		$examined = 0;
		foreach ( $imports['batches'] as $candidate_id => $batch ) {
			if ( isset( $batch['storage'] ) || $batch['actor'] !== $actor || $batch['root'] !== $root || $batch['revision'] !== $context['revision'] || self::vwv_root_fingerprint( $context ) !== $batch['root_fingerprint'] || ! $batch['rows'] || $batch['terminal'] < 1 || array_filter(
				$batch['rows'],
				static function ( $row ) {
					return 'complete' !== $row['status'] || '' !== $row['error'] || array() !== $row['review']; }
			) ) {
				continue;
			}
			if ( ++$examined > 10 || microtime( true ) > $deadline ) {
				break;
			}
			$proof = VWV_Protection::vwv_completion_proof( $candidate_id, $actor );
			if ( is_wp_error( $proof ) || ( $state['protection']['lease']['entry'] ?? null ) === $proof['entry'] ) {
				continue;
			}
			$completed = self::vwv_projection( $batch, $proof );
			if ( ! self::vwv_completed( $candidate_id, $completed, $imports, $state ) || strlen( wp_json_encode( $completed ) ) >= strlen( wp_json_encode( $batch ) ) || VWV_Protection::vwv_completion_proof( $candidate_id, $actor ) !== $proof || VWV_Source_Runtime::vwv_compaction_fence( $actor, $root ) !== $held || microtime( true ) > $deadline ) {
				continue;
			}
			$result = VWV_Admission::vwv_change(
				static function ( $current ) use ( $state, $imports, $candidate_id, $batch, $completed ) {
					$next = self::vwv_state( $current );
					if ( is_wp_error( $next ) || ( $current['protection'] ?? null ) !== $state['protection'] || ( $next['batches'][ $candidate_id ] ?? null ) !== $batch ) {
						return self::vwv_error( 'compaction_changed' );
					}
					foreach ( $batch['rows'] as $row ) {
						if ( ( $next['mappings'][ $row['mapping'] ] ?? null ) !== ( $imports['mappings'][ $row['mapping'] ] ?? null ) ) {
							return self::vwv_error( 'compaction_changed' );
						}
					}
					$next['batches'][ $candidate_id ] = $completed;
					return self::vwv_next( $current, $next );
				}
			);
			if ( is_wp_error( $result ) ) {
				return $result;
			}
			return VWV_Source_Runtime::vwv_compaction_fence( $actor, $root ) === $held && VWV_Protection::vwv_completion_proof( $candidate_id, $actor ) === $proof ? true : self::vwv_error( 'compaction_changed' );
		}
		return self::vwv_error( 'batch_capacity' );
	}

	/**
	 * Finds retained native references before optional old-history removal.
	 *
	 * @since 1.0.0
	 * @param array $state Current authoritative Admission snapshot.
	 * @return array|WP_Error Referenced batch set or unavailable native evidence.
	 */
	private static function vwv_retained_batches( array $state ) {
		foreach ( array( 'protection', 'source_runtime', 'remote_runtime', 'jobs' ) as $namespace ) {
			if ( isset( $state[ $namespace ] ) && ! is_array( $state[ $namespace ] ) ) {
				return self::vwv_error( 'retention_evidence' ); }
		}
		foreach ( array(
			'protection'     => 'entries',
			'source_runtime' => 'continuations',
			'remote_runtime' => 'operations',
		) as $namespace => $field ) {
			if ( isset( $state[ $namespace ][ $field ] ) && ! is_array( $state[ $namespace ][ $field ] ) ) {
				return self::vwv_error( 'retention_evidence' ); }
		}
		if ( count( $state['jobs'] ?? array() ) > 25000 ) {
			return self::vwv_error( 'retention_evidence' ); }
		$references = array();
		foreach ( $state['protection']['entries'] ?? array() as $entry ) {
			foreach ( $entry['batches'] ?? array() as $id ) {
				$references[ $id ] = true;
			}
		}
		foreach ( $state['source_runtime']['continuations'] ?? array() as $payload ) {
			if ( self::vwv_hex( $payload['batch'] ?? null, 64 ) ) {
				$references[ $payload['batch'] ] = true;
			}
		}
		foreach ( $state['remote_runtime']['operations'] ?? array() as $operation ) {
			if ( self::vwv_hex( $operation['progress']['batch'] ?? null, 64 ) ) {
				$references[ $operation['progress']['batch'] ] = true;
			}
		}
		$deadline = microtime( true ) + 20;
		foreach ( $state['jobs'] ?? array() as $key => $id ) {
			if ( microtime( true ) > $deadline ) {
				return self::vwv_error( 'retention_evidence' );
			}
			if ( ! is_int( $id ) || $id < 1 || ! self::vwv_hex( $key, 64 ) ) {
				return self::vwv_error( 'retention_evidence' ); }
			wp_cache_delete( $id, 'post_meta' );
			$rows = get_post_meta( $id, '_vwv_job', false );
			if ( ! is_int( $id ) || 'vwv_job' !== get_post_type( $id ) || ! is_array( $rows ) || 1 !== count( $rows ) || ! is_array( $rows[0] ) || ( $rows[0]['key'] ?? null ) !== $key || ! is_array( $rows[0]['payload'] ?? null ) ) {
				return self::vwv_error( 'retention_evidence' );
			}
			if ( self::vwv_hex( $rows[0]['payload']['batch'] ?? null, 64 ) ) {
				$references[ $rows[0]['payload']['batch'] ] = true;
			}
		}
		return $references;
	}

	/**
	 * Proves ordinary unreferenced document history before retention removes it.
	 *
	 * @since 1.0.0
	 * @param string $id Exact retained batch ID.
	 * @param array  $batch Full completed batch.
	 * @param array  $imports Current immutable mapping namespace.
	 * @param int    $actor Current manager.
	 * @param float  $deadline Cooperative absolute deadline.
	 * @return bool True only for an independently proved ordinary publication.
	 */
	private static function vwv_retention_proof( $id, array $batch, array $imports, $actor, $deadline ) {
		if ( isset( $batch['storage'] ) || $batch['actor'] !== $actor || ! $batch['rows'] ) {
			return false;
		}
		$context = self::vwv_authority( 'verify', $actor, $batch['root'] );
		if ( is_wp_error( $context ) || $batch['revision'] !== $context['revision'] || self::vwv_root_fingerprint( $context ) !== $batch['root_fingerprint'] ) {
			return false;
		}
		foreach ( $batch['rows'] as $row ) {
			if ( array_key_exists( 'recovery_history', $row ) ) {
				return false;
			}
			$mapping = $imports['mappings'][ $row['mapping'] ?? '' ] ?? null;
			if ( 'complete' !== $row['status'] || array() !== $row['review'] || '' !== $row['error'] || 'document' !== ( $row['row']['kind'] ?? null ) || array() !== ( $row['row']['package'] ?? null ) || ! is_array( $mapping ) || ( $mapping['batch'] ?? null ) !== $id || ( $mapping['operation'] ?? null ) !== $row['operation'] || ( $mapping['claim'] ?? null ) !== $row['claim'] || ( $mapping['file'] ?? null ) !== $row['file'] || 'complete' !== ( $mapping['status'] ?? null ) ) {
				return false;
			}
			$sources = self::vwv_sources( $row['row'], $context, $actor, $deadline );
			$request = array(
				'actor'           => $actor,
				'root'            => $batch['root'],
				'revision'        => $batch['revision'],
				'context'         => $context,
				'operation'       => $row['operation'],
				'review'          => $row['review'],
				'source_metadata' => $row['source_metadata'],
				'row'             => $row['row'],
				'sources'         => $sources,
			);
			if ( is_wp_error( $sources ) || true !== self::vwv_outcome( $row['file'], $request, $deadline ) ) {
				return false;
			}
		}
		return microtime( true ) <= $deadline;
	}

	/**
	 * Reads one current native publication without replaying its producer.
	 *
	 * @since 1.0.0
	 * @param string $batch Actual batch digest.
	 * @param int    $index Actual row index.
	 * @param string $operation Original import operation.
	 * @param string $claim Original import claim.
	 * @param int    $file Actual protected file.
	 * @return array|WP_Error Verified immutable publication.
	 */
	public static function vwv_storage_publication( string $batch, int $index, string $operation, string $claim, int $file ) {
		$state   = VWV_Admission::vwv_read();
		$imports = is_array( $state ) ? self::vwv_state( $state ) : self::vwv_error( 'state' );
		$input   = is_array( $imports ) ? ( $imports['batches'][ $batch ] ?? null ) : null;
		$row     = is_array( $input ) ? ( $input['rows'][ $index ] ?? null ) : null;
		$mapping = is_array( $row ) ? ( $imports['mappings'][ $row['mapping'] ?? '' ] ?? null ) : null;
		if ( ! self::vwv_hex( $batch, 64 ) || $index < 0 || $index > 99 || ! self::vwv_hex( $operation, 64 ) || ! self::vwv_hex( $claim, 64 ) || $file < 1 || ! is_array( $row ) || 'complete' !== ( $row['status'] ?? null ) || array() !== ( $row['review'] ?? null ) || '' !== ( $row['error'] ?? null ) || ( $row['operation'] ?? null ) !== $operation || ( $row['claim'] ?? null ) !== $claim || ( $row['file'] ?? null ) !== $file || ! is_array( $mapping ) || ( $mapping['batch'] ?? null ) !== $batch || ( $mapping['operation'] ?? null ) !== $operation || ( $mapping['claim'] ?? null ) !== $claim || ( $mapping['file'] ?? null ) !== $file || 'complete' !== ( $mapping['status'] ?? null ) ) {
			return self::vwv_error( 'storage_publication' );
		}
		$context = self::vwv_authority( 'verify', $input['actor'], $input['root'] );
		if ( is_wp_error( $context ) || $context['revision'] !== $input['revision'] || self::vwv_root_fingerprint( $context ) !== $input['root_fingerprint'] ) {
			return self::vwv_error( 'storage_configuration' );
		}
		$record  = VWV_Store::vwv_record( $file );
		$receipt = is_array( $record ) ? ( $record['integration']['import'] ?? null ) : null;
		if ( ! is_array( $record ) || ! is_array( $receipt ) || isset( $record['integration']['import_pending'] ) || 'protected' !== ( $record['status'] ?? null ) || 'private' !== get_post_status( $file ) || ! self::vwv_owned( $record, $input['actor'] ) ) {
			return self::vwv_error( 'storage_record' );
		}
		$compact = 'completed-v1' === ( $input['storage'] ?? null );
		if ( $compact ) {
			$proof = VWV_Protection::vwv_completion_proof( $batch, $input['actor'] );
			if ( is_wp_error( $proof ) || ! self::vwv_completed( $batch, $input, $imports, $state ) || ( $proof['native'][ $file ] ?? null ) !== ( $row['native'] ?? null ) ) {
				return self::vwv_error( 'storage_completion' );
			}
		} else {
			$deadline   = microtime( true ) + 20;
			$sources    = self::vwv_sources( $row['row'], $context, $input['actor'], $deadline );
			$comparison = $sources;
			if ( is_array( $comparison ) ) {
				foreach ( $comparison as &$source ) {
					unset( $source['absolute_path'] );
				}
				unset( $source );
			}
			if ( ! is_array( $comparison ) || $comparison !== $row['sources'] ) {
				return self::vwv_error( 'storage_sources' );
			}
			$references = array();
			foreach ( $row['row']['package'] as $member ) {
				foreach ( $input['rows'] as $child ) {
					if ( $child['key'] === $member['file'] && 'complete' === $child['status'] ) {
						$references[ $member['file'] ] = $child['file'];
					}
				}
			}
			$request = array(
				'batch'           => $batch,
				'index'           => $index,
				'operation'       => $operation,
				'claim'           => $claim,
				'fresh'           => false,
				'actor'           => $input['actor'],
				'root'            => $input['root'],
				'revision'        => $input['revision'],
				'row'             => $row['row'],
				'review'          => $row['review'],
				'source_metadata' => $row['source_metadata'],
				'sources'         => $sources,
				'references'      => $references,
				'context'         => $context,
			);
			if ( is_wp_error( $sources ) || true !== self::vwv_outcome( $file, $request, $deadline ) ) {
				return self::vwv_error( 'storage_outcome' );
			}
		}
		$members = array();
		foreach ( $row['row']['versions'] as $version ) {
			$native = $receipt['versions'][ $version['key'] ] ?? '';
			foreach ( $version['members'] as $member ) {
				$target = $receipt['members'][ $version['key'] ][ $member['key'] ] ?? '';
				$source = VWV_File_Services::vwv_storage( $file, $native, $target );
				if ( is_wp_error( $source ) || $source['member']['size'] !== $member['size'] || $source['member']['sha256'] !== $member['sha256'] ) {
					return self::vwv_error( 'storage_member' );
				}
				$members[] = array(
					'version' => $native,
					'member'  => $target,
					'binding' => $source['binding'],
					'size'    => $member['size'],
					'sha256'  => $member['sha256'],
				);
			}
		}
		return array(
			'format'         => $compact ? 'completed-v1' : 'full',
			'batch'          => $batch,
			'index'          => $index,
			'operation'      => $operation,
			'claim'          => $claim,
			'mapping'        => $row['mapping'],
			'file'           => $file,
			'owner'          => $record['owner'],
			'receipt_sha256' => hash( 'sha256', wp_json_encode( $receipt ) ),
			'record_sha256'  => hash( 'sha256', wp_json_encode( array( $record['owner'], $record['current'], $record['versions'], $receipt ) ) ),
			'members'        => $members,
		);
	}
}
