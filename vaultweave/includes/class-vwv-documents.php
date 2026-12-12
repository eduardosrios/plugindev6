<?php
/**
 * Private document metadata, extraction, discovery and maintenance.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Implements document workflows through the shared record and policy APIs.
 *
 * @since 1.0.0
 */
final class VWV_Documents {

	/**
	 * Maximum input bytes accepted by the local extraction engine.
	 *
	 * @since 1.0.0
	 * @var int
	 */
	const VWV_MAX_INPUT = 16777216;

	/**
	 * Maximum extracted bytes retained for one document.
	 *
	 * @since 1.0.0
	 * @var int
	 */
	const VWV_MAX_TEXT = 2097152;

	/**
	 * File extensions handled by the Office and OpenDocument reader.
	 *
	 * @since 1.0.0
	 * @var string[]
	 */
	private const VWV_OFFICE_EXTENSIONS = array( 'docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp' );

	/**
	 * File extensions handled by the plain UTF-8 text reader.
	 *
	 * @since 1.0.0
	 * @var string[]
	 */
	private const VWV_TEXT_EXTENSIONS = array( 'txt', 'csv', 'md' );

	/**
	 * Canonical job type for one current local document index.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private const VWV_INDEX_JOB = 'document_index';

	/**
	 * Current manager-initiated execution, bound to this request only.
	 *
	 * @since 1.0.0
	 * @var array|null
	 */
	private static ?array $vwv_index_request = null;

	/**
	 * Authorizes the actual actor to manage a file.
	 *
	 * @since 1.0.0
	 * @param int $id File ID.
	 * @param int $actor Optional. Current actor ID; zero resolves current user.
	 * @return array|WP_Error Internal record or an authorization error.
	 */
	private static function vwv_authorize( $id, $actor = 0 ) {
		$current = get_current_user_id();
		if ( ! is_int( $id ) || $id < 1 || ! is_int( $actor ) || $actor < 0 || ! $current || ( $actor && $actor !== $current ) ) {
			return new WP_Error( 'vwv_document_actor', __( 'Sign in with an authorized account.', 'vaultweave' ) );
		}
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		if ( ! user_can( $current, 'manage_vwv' ) && ( $record['owner'] !== $current || ! user_can( $current, 'manage_own_vwv' ) ) ) {
			return new WP_Error( 'vwv_document_permission', __( 'You cannot manage this file.', 'vaultweave' ) );
		}
		return $record;
	}

	/**
	 * Validates typed custom fields without changing unspecified fields.
	 *
	 * @since 1.0.0
	 * @param array $fields Keyed type, value and optional label/options definitions.
	 * @return array|WP_Error Validated field patch or a precise input error.
	 */
	public static function vwv_validate_fields( array $fields ) {
		if ( count( $fields ) > 40 ) {
			return new WP_Error( 'vwv_field_limit', __( 'Use no more than 40 document fields.', 'vaultweave' ) );
		}
		$clean = array();
		foreach ( $fields as $key => $field ) {
			if ( ! is_string( $key ) || ! preg_match( '/^[a-z][a-z0-9_]{0,47}$/D', $key ) || ! is_array( $field ) || ! isset( $field['type'] ) || ! array_key_exists( 'value', $field ) || array_diff( array_keys( $field ), array( 'type', 'value', 'label', 'options' ) ) ) {
				return new WP_Error( 'vwv_field_shape', __( 'A document field has an invalid definition.', 'vaultweave' ) );
			}
			$type  = $field['type'];
			$value = $field['value'];
			$label = $field['label'] ?? $key;
			if ( ! is_string( $type ) || ! in_array( $type, array( 'text', 'number', 'boolean', 'date', 'choice' ), true ) || ! is_string( $label ) || strlen( $label ) > 160 ) {
				return new WP_Error( 'vwv_field_type', __( 'Choose a supported document field type and label.', 'vaultweave' ) );
			}
			if ( 'reference_number' === $key && ( 'text' !== $type || ! is_string( $value ) || strlen( $value ) > 128 ) ) {
				return new WP_Error( 'vwv_reference', __( 'The reference number must be text of at most 128 bytes.', 'vaultweave' ) );
			}
			if ( 'text' === $type && ( ! is_string( $value ) || strlen( $value ) > 4096 || 1 !== preg_match( '//u', $value ) ) ) {
				return new WP_Error( 'vwv_field_text', __( 'Enter valid, bounded UTF-8 text.', 'vaultweave' ) );
			}
			if ( 'number' === $type && ( ( ! is_int( $value ) && ! is_float( $value ) ) || ! is_finite( (float) $value ) ) ) {
				return new WP_Error( 'vwv_field_number', __( 'Enter a finite numeric field value.', 'vaultweave' ) );
			}
			if ( 'boolean' === $type && ! is_bool( $value ) ) {
				return new WP_Error( 'vwv_field_boolean', __( 'A boolean field must be on or off.', 'vaultweave' ) );
			}
			if ( 'date' === $type && ! self::vwv_valid_date( $value ) ) {
				return new WP_Error( 'vwv_field_date', __( 'Enter a real date in YYYY-MM-DD format.', 'vaultweave' ) );
			}
			$prepared = array(
				'type'  => $type,
				'label' => sanitize_text_field( $label ),
				'value' => 'text' === $type ? sanitize_textarea_field( $value ) : $value,
			);
			if ( 'choice' === $type ) {
				$options = $field['options'] ?? null;
				if ( ! is_array( $options ) || ! $options || count( $options ) > 50 || ! is_string( $value ) ) {
					return new WP_Error( 'vwv_field_choice', __( 'Define a bounded list of text choices.', 'vaultweave' ) );
				}
				foreach ( $options as $option ) {
					if ( ! is_string( $option ) || strlen( $option ) > 160 || sanitize_text_field( $option ) !== $option ) {
						return new WP_Error( 'vwv_field_choice', __( 'Each choice must be plain text.', 'vaultweave' ) );
					}
				}
				if ( ! in_array( $value, $options, true ) ) {
					return new WP_Error( 'vwv_field_choice', __( 'Select one of the defined choices.', 'vaultweave' ) );
				}
				$prepared['options'] = array_values( array_unique( $options ) );
			} elseif ( isset( $field['options'] ) ) {
				return new WP_Error( 'vwv_field_options', __( 'Only choice fields accept options.', 'vaultweave' ) );
			}
			$clean[ $key ] = $prepared;
		}
		return $clean;
	}

	/**
	 * Saves an authorized patch of document metadata.
	 *
	 * @since 1.0.0
	 * @param int   $id File ID.
	 * @param array $fields Typed field patch; omitted existing fields survive.
	 * @param int   $actor Optional. Current actor ID. Default zero.
	 * @return array|WP_Error Saved internal record or an error.
	 */
	public static function vwv_save_fields( $id, array $fields, $actor = 0 ) {
		$record = self::vwv_authorize( $id, $actor );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$clean = self::vwv_validate_fields( $fields );
		if ( is_wp_error( $clean ) ) {
			return $clean;
		}
		$existing = $record['fields'] ?? array();
		if ( ! is_array( $existing ) || count( array_merge( $existing, $clean ) ) > 40 ) {
			return new WP_Error( 'vwv_field_limit', __( 'The saved field collection is invalid or too large.', 'vaultweave' ) );
		}
		return VWV_Store::vwv_notice_record(
			$id,
			static function ( $candidate ) use ( $id, $actor, $clean ) {
				$authorized = self::vwv_authorize( $id, $actor );
				$fields     = $candidate['fields'] ?? array();
				if ( is_wp_error( $authorized ) || ! is_array( $fields ) || count( array_merge( $fields, $clean ) ) > 40 ) {
					return new WP_Error( 'vwv_field_changed', __( 'The typed fields or file authority changed.', 'vaultweave' ) );
				}
				return array( 'fields' => array_merge( $fields, $clean ) );
			},
			array(
				'kind'      => 'edit',
				'operation' => 'fields:' . wp_generate_uuid4(),
				'first'     => false,
			)
		);
	}

	/**
	 * Checks the shared scope of the native document field editor.
	 *
	 * @since 1.0.0
	 * @param int   $file Actual native file ID.
	 * @param array $record Current internal record.
	 * @return bool Whether the current manager may edit one document field.
	 */
	public static function vwv_document_field_editable( int $file, array $record ): bool {
		return $file > 0 && ( $record['id'] ?? null ) === $file && 'private' === get_post_status( $file ) && 'protected' === ( $record['status'] ?? null ) && ! isset( $record['integration']['package'] ) && empty( $record['integration']['import_pending'] ) && get_current_user_id() > 0 && current_user_can( 'manage_vwv' );
	}

	/**
	 * Binds public display approval to one exact canonical typed definition.
	 *
	 * @since 1.0.0
	 * @param int    $file Actual native file ID.
	 * @param string $key Canonical document field key.
	 * @param mixed  $definition Current private field definition.
	 * @return string Versioned digest, or empty on an invalid definition.
	 */
	public static function vwv_library_field_approval( int $file, string $key, mixed $definition ): string {
		$clean = self::vwv_validate_fields( array( $key => $definition ) );
		if ( $file < 1 || is_wp_error( $clean ) || $definition !== $clean[ $key ] ) {
			return '';
		}
		$encoded = wp_json_encode( array( $file, $key, self::vwv_exact_field_value( $definition ) ) );
		return is_string( $encoded ) ? 'v1:' . hash( 'sha256', $encoded ) : '';
	}

	/**
	 * Formats a finite decimal without losing its stored numeric value.
	 *
	 * @since 1.0.0
	 * @param float $value Stored numeric value.
	 * @return string Locale-independent display text, or empty on invalid input.
	 */
	public static function vwv_library_number_text( float $value ): string {
		if ( ! is_finite( $value ) ) {
			return '';
		}
		$decimal = wp_json_encode( $value, JSON_PRESERVE_ZERO_FRACTION );
		if ( is_string( $decimal ) && pack( 'E', (float) $decimal ) === pack( 'E', $value ) ) {
			return $decimal;
		}
		for ( $digits = 1; $digits <= 17; ++$digits ) {
			$decimal = sprintf( '%.*h', $digits, $value );
			if ( pack( 'E', (float) $decimal ) === pack( 'E', $value ) ) {
				return strpbrk( $decimal, '.eE' ) ? $decimal : $decimal . '.0';
			}
		}
		return '';
	}

	/**
	 * Binds the form to the current value and its exact visibility approval.
	 *
	 * @since 1.0.0
	 * @param array  $record Current internal record.
	 * @param string $key Canonical field key.
	 * @return string Expected state of the field the manager selected.
	 */
	public static function vwv_document_field_expected( array $record, string $key ): string {
		$fields   = $record['fields'] ?? array();
		$approval = $record['library_fields'] ?? array();
		if ( ! is_array( $fields ) || ! array_key_exists( $key, $fields ) ) {
			return 'new';
		}
		return hash( 'sha256', maybe_serialize( array( $record['id'], $key, self::vwv_exact_field_value( $fields[ $key ] ), is_array( $approval ) ? ( $approval[ $key ] ?? null ) : null ) ) );
	}

	/**
	 * Saves a typed field and its explicit library approval in one record change.
	 *
	 * @since 1.0.0
	 * @param int    $file Actual native file ID.
	 * @param string $key Canonical field key.
	 * @param array  $definition One typed document field.
	 * @param bool   $visible Explicit manager choice.
	 * @param string $expected Expected state from the actual editor.
	 * @return array|WP_Error Saved internal record or an input/authority error.
	 */
	public static function vwv_save_document_field( int $file, string $key, array $definition, bool $visible, string $expected ): array|WP_Error {
		$actor  = get_current_user_id();
		$record = self::vwv_authorize( $file, $actor );
		$denied = new WP_Error( 'vwv_document_field_permission', __( 'Only a manager can edit fields for this protected file.', 'vaultweave' ) );
		if ( is_wp_error( $record ) || ! self::vwv_document_field_editable( $file, $record ) ) {
			return $denied;
		}
		$clean = self::vwv_validate_fields( array( $key => $definition ) );
		if ( is_wp_error( $clean ) ) {
			return $clean;
		}
		return VWV_Store::vwv_notice_record(
			$file,
			static function ( $candidate ) use ( $actor, $file, $key, $clean, $visible, $expected, $denied ) {
				if ( get_current_user_id() !== $actor || ! self::vwv_document_field_editable( $file, $candidate ) ) {
					return $denied;
				}
				$fields = $candidate['fields'] ?? array();
				if ( ! is_array( $fields ) || ! hash_equals( self::vwv_document_field_expected( $candidate, $key ), $expected ) ) {
					return new WP_Error( 'vwv_document_field_changed', __( 'This field changed. Reload it before saving again.', 'vaultweave' ) );
				}
				$field          = self::vwv_preserve_text_newlines( $clean[ $key ], $fields[ $key ] ?? null );
				$fields[ $key ] = $field;
				if ( count( $fields ) > 40 ) {
					return new WP_Error( 'vwv_field_limit', __( 'Use no more than 40 document fields.', 'vaultweave' ) );
				}
				$approvals = $candidate['library_fields'] ?? array();
				$approvals = is_array( $approvals ) ? array_intersect_key( $approvals, $fields ) : array();
				unset( $approvals[ $key ] );
				if ( $visible ) {
					$digest = self::vwv_library_field_approval( $file, $key, $field );
					if ( '' === $digest ) {
						return new WP_Error( 'vwv_document_field_approval', __( 'This field could not be approved for display.', 'vaultweave' ) );
					}
					$approvals[ $key ] = $digest;
				}
				return array(
					'fields'         => $fields,
					'library_fields' => $approvals,
				);
			},
			array(
				'kind'      => 'edit',
				'operation' => 'fields:' . wp_generate_uuid4(),
				'first'     => false,
			)
		);
	}

	/**
	 * Encodes finite floats by bits for exact hashes at any PHP display precision.
	 *
	 * @since 1.0.0
	 * @param mixed $field Current field definition.
	 * @return mixed Definition with an exact float encoding when needed.
	 */
	private static function vwv_exact_field_value( mixed $field ): mixed {
		if ( is_float( $field['value'] ?? null ) ) {
			$field['value'] = array( bin2hex( pack( 'E', $field['value'] ) ) );
		}
		return $field;
	}

	/**
	 * Preserves stored line endings when the browser submitted the same text.
	 *
	 * @since 1.0.0
	 * @param array $field Validated submitted definition.
	 * @param mixed $previous Previously stored definition.
	 * @return array Text-preserving submitted definition.
	 */
	private static function vwv_preserve_text_newlines( array $field, mixed $previous ): array {
		if ( 'text' === $field['type'] && 'text' === ( $previous['type'] ?? null ) && is_string( $previous['value'] ?? null ) && str_replace( array( "\r\n", "\r" ), "\n", $previous['value'] ) === $field['value'] ) {
			$field['value'] = $previous['value'];
		}
		return $field;
	}

	/**
	 * Checks an exact Gregorian date without coercing malformed values.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate YYYY-MM-DD date.
	 * @return bool Whether the value is an actual date.
	 */
	private static function vwv_valid_date( $value ) {
		return is_string( $value ) && 1 === preg_match( '/^([0-9]{4})-([0-9]{2})-([0-9]{2})$/D', $value, $parts ) && checkdate( (int) $parts[2], (int) $parts[3], (int) $parts[1] );
	}

	/**
	 * Reads a bounded regular file already validated by the shared vault.
	 *
	 * @since 1.0.0
	 * @param array $manifest Internal immutable member with absolute_path.
	 * @return string|WP_Error Exact bytes or a safe read error.
	 */
	private static function vwv_read( array $manifest ) {
		$path = $manifest['absolute_path'] ?? null;
		if ( ! is_string( $path ) || ! is_file( $path ) || is_link( $path ) ) {
			return new WP_Error( 'vwv_extract_missing', __( 'The document source is unavailable.', 'vaultweave' ) );
		}
		try {
			$file = new SplFileObject( $path, 'rb' );
			$size = $file->getSize();
			if ( $size < 1 || $size > self::VWV_MAX_INPUT ) {
				return new WP_Error( 'vwv_extract_size', __( 'Local extraction accepts nonempty files up to 16 MiB.', 'vaultweave' ) );
			}
			$bytes = '';
			$read  = 0;
			while ( ! $file->eof() && $read <= self::VWV_MAX_INPUT ) {
				$chunk = $file->fread( min( 65536, self::VWV_MAX_INPUT + 1 - $read ) );
				if ( false === $chunk || ( '' === $chunk && ! $file->eof() ) ) {
					return new WP_Error( 'vwv_extract_read', __( 'The document stream stopped before completion.', 'vaultweave' ) );
				}
				$bytes .= $chunk;
				$read  += strlen( $chunk );
			}
			if ( strlen( $bytes ) !== $size ) {
				return new WP_Error( 'vwv_extract_read', __( 'The document changed or could not be completely read.', 'vaultweave' ) );
			}
			if ( ! isset( $manifest['sha256'] ) || ! is_string( $manifest['sha256'] ) || ! hash_equals( $manifest['sha256'], hash( 'sha256', $bytes ) ) ) {
				return new WP_Error( 'vwv_extract_changed', __( 'The document bytes no longer match the protected version.', 'vaultweave' ) );
			}
			return $bytes;
		} catch ( RuntimeException $error ) {
			return new WP_Error( 'vwv_extract_read', __( 'The document could not be read.', 'vaultweave' ) );
		}
	}

	/**
	 * Extracts supported local document text for an authorized manager.
	 *
	 * @since 1.0.0
	 * @param int $id File ID.
	 * @param int $actor Optional. Current actor ID. Default zero.
	 * @return array|WP_Error Format and one-based pages, or explicit failure.
	 */
	public static function vwv_extract( $id, $actor = 0 ) {
		return self::vwv_extract_source( $id, $actor );
	}

	/**
	 * Uses the existing authorized reader with an optional exact current binding.
	 *
	 * @since 1.0.0
	 * @param int        $id     Current managed file.
	 * @param int        $actor  Actual current actor or zero.
	 * @param array|null $source Expected primary document for a queued job.
	 * @return array|WP_Error Extraction result or explicit failure.
	 */
	private static function vwv_extract_source( $id, $actor, ?array $source = null ) {
		$record = self::vwv_authorize( $id, $actor );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		if ( null !== $source && self::vwv_index_source( $record ) !== $source ) {
			return self::vwv_index_changed();
		}
		$prepared = is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ? VWV_Commerce_Runtime::vwv_prepare_consumer( array( $id ) ) : new WP_Error( 'vwv_purchase_unavailable', __( 'Current paid access preparation is unavailable.', 'vaultweave' ) );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		return VWV_File_Runtime::vwv_with_plaintext(
			$id,
			$source['version'] ?? '',
			$source['member_id'] ?? '',
			'extract',
			array(),
			static function ( $bytes, $identity ) {
				$manifest                  = $identity;
				$manifest['absolute_path'] = $bytes['path'];
				return self::vwv_extract_manifest( $manifest );
			}
		);
	}

	/**
	 * Extracts bounded Office/OpenDocument XML without fetching external data.
	 *
	 * @since 1.0.0
	 * @param array  $manifest Internal file member.
	 * @param string $extension Supported document extension.
	 * @return array|WP_Error Extracted pages or a format/dependency error.
	 */
	private static function vwv_office( array $manifest, $extension ) {
		if ( ! class_exists( 'ZipArchive' ) || ! class_exists( 'XMLReader' ) ) {
			return new WP_Error( 'vwv_extract_dependency', __( 'Local document extraction requires ZIP and XMLReader.', 'vaultweave' ) );
		}
		$path = $manifest['absolute_path'] ?? '';
		if ( ! is_string( $path ) || ! is_file( $path ) || is_link( $path ) || filesize( $path ) > self::VWV_MAX_INPUT ) {
			return new WP_Error( 'vwv_extract_size', __( 'The local document is missing or exceeds 16 MiB.', 'vaultweave' ) );
		}
		$zip = new ZipArchive();
		if ( true !== $zip->open( $path, ZipArchive::RDONLY ) ) {
			return new WP_Error( 'vwv_extract_archive', __( 'The document archive could not be opened.', 'vaultweave' ) );
		}
		try {
			$entry_count = count( $zip );
			if ( $entry_count > 2000 ) {
				return new WP_Error( 'vwv_extract_archive', __( 'The document contains too many archive entries.', 'vaultweave' ) );
			}
			$entries = array();
			$total   = 0;
			for ( $i = 0; $i < $entry_count; ++$i ) {
				$stat = $zip->statIndex( $i );
				if ( ! is_array( $stat ) || ! isset( $stat['name'], $stat['size'] ) || $stat['size'] < 0 || ( isset( $stat['encryption_method'] ) && $stat['encryption_method'] ) ) {
					return new WP_Error( 'vwv_extract_archive', __( 'Encrypted or malformed document archives are unsupported.', 'vaultweave' ) );
				}
				$name = $stat['name'];
				$use  = ( 'docx' === $extension && 'word/document.xml' === $name ) || ( 'xlsx' === $extension && ( 'xl/sharedStrings.xml' === $name || preg_match( '#^xl/worksheets/sheet[0-9]+\.xml$#D', $name ) ) ) || ( 'pptx' === $extension && preg_match( '#^ppt/slides/slide[0-9]+\.xml$#D', $name ) ) || ( in_array( $extension, array( 'odt', 'ods', 'odp' ), true ) && 'content.xml' === $name );
				if ( ! $use ) {
					continue;
				}
				$total += $stat['size'];
				if ( $stat['size'] > self::VWV_MAX_TEXT || $total > self::VWV_MAX_INPUT ) {
					return new WP_Error( 'vwv_extract_archive_limit', __( 'The document XML exceeds the bounded extraction limit.', 'vaultweave' ) );
				}
				$entries[ $name ] = $i;
			}
			if ( ! $entries ) {
				return new WP_Error( 'vwv_extract_archive', __( 'Required document XML is missing.', 'vaultweave' ) );
			}
			uksort( $entries, 'strnatcmp' );
			$pages  = array();
			$shared = array();
			foreach ( $entries as $name => $index ) {
				$xml = $zip->getFromIndex( $index, self::VWV_MAX_TEXT + 1 );
				if ( ! is_string( $xml ) || strlen( $xml ) > self::VWV_MAX_TEXT ) {
					return new WP_Error( 'vwv_extract_xml', __( 'The document XML could not be read.', 'vaultweave' ) );
				}
				$text = self::vwv_xml( $xml, $shared, 'xlsx' === $extension && 'xl/sharedStrings.xml' !== $name );
				if ( is_wp_error( $text ) ) {
					return $text;
				}
				if ( 'xl/sharedStrings.xml' === $name ) {
					$shared = $text['strings'];
				} else {
					$pages[ count( $pages ) + 1 ] = $text['text'];
				}
			}
			return array(
				'format' => $extension,
				'pages'  => $pages,
			);
		} finally {
			$zip->close();
		}
	}

	/**
	 * Reads textual XML nodes with DTD/entity/network expansion prohibited.
	 *
	 * @since 1.0.0
	 * @param string $xml Bounded document XML.
	 * @param array  $shared Optional. Spreadsheet shared strings. Default none.
	 * @param bool   $worksheet Optional. Resolve shared-string cells. Default false.
	 * @return array|WP_Error Plain text/shared strings or an XML error.
	 */
	private static function vwv_xml( $xml, array $shared = array(), $worksheet = false ) {
		if ( 1 !== preg_match( '//u', $xml ) || preg_match( '/<!\s*(DOCTYPE|ENTITY)\b/i', $xml ) ) {
			return new WP_Error( 'vwv_extract_xml', __( 'Unsafe or unsupported document XML was rejected.', 'vaultweave' ) );
		}
		$previous = libxml_use_internal_errors( true );
		$reader   = new XMLReader();
		$text     = '';
		$strings  = array();
		$in_si    = false;
		$item     = '';
		$cell     = false;
		$cell_s   = false;
		try {
			if ( ! $reader->XML( $xml, null, LIBXML_NONET | LIBXML_COMPACT ) ) {
				return new WP_Error( 'vwv_extract_xml', __( 'Document XML is malformed.', 'vaultweave' ) );
			}
			$reader->setParserProperty( XMLReader::LOADDTD, false );
			$reader->setParserProperty( XMLReader::SUBST_ENTITIES, false );
			while ( $reader->read() ) {
				$name = $reader->localName;
				if ( XMLReader::DOC_TYPE === $reader->nodeType || XMLReader::ENTITY_REF === $reader->nodeType ) {
					return new WP_Error( 'vwv_extract_xml', __( 'Document entities are not supported.', 'vaultweave' ) );
				}
				if ( XMLReader::ELEMENT === $reader->nodeType ) {
					if ( 'si' === $name ) {
						$in_si = true;
						$item  = '';
					}
					if ( $worksheet && 'c' === $name ) {
						$cell   = true;
						$cell_s = 's' === $reader->getAttribute( 't' );
					}
					if ( in_array( $name, array( 't', 'v', 'p', 'tab', 'br' ), true ) ) {
						$text .= ' ';
					}
				} elseif ( XMLReader::TEXT === $reader->nodeType || XMLReader::CDATA === $reader->nodeType || XMLReader::SIGNIFICANT_WHITESPACE === $reader->nodeType ) {
					$value = $reader->value;
					if ( $worksheet && $cell && $cell_s ) {
						if ( ! ctype_digit( $value ) || ! array_key_exists( (int) $value, $shared ) ) {
							return new WP_Error( 'vwv_extract_xml', __( 'A spreadsheet references a missing shared string.', 'vaultweave' ) );
						}
						$value = $shared[ (int) $value ];
					}
					$text .= $value;
					if ( $in_si ) {
						$item .= $value;
					}
				} elseif ( XMLReader::END_ELEMENT === $reader->nodeType ) {
					if ( 'si' === $name && $in_si ) {
						$strings[] = $item;
						$in_si     = false;
					}
					if ( 'c' === $name ) {
						$cell   = false;
						$cell_s = false;
					}
					if ( in_array( $name, array( 'p', 'row' ), true ) ) {
						$text .= "\n";
					}
				}
				if ( strlen( $text ) > self::VWV_MAX_TEXT ) {
					return new WP_Error( 'vwv_extract_limit', __( 'The extracted XML text exceeds 2 MiB.', 'vaultweave' ) );
				}
			}
			foreach ( libxml_get_errors() as $error ) {
				if ( $error->level >= LIBXML_ERR_ERROR ) {
					return new WP_Error( 'vwv_extract_xml', __( 'Document XML is malformed.', 'vaultweave' ) );
				}
			}
			return array(
				'text'    => $text,
				'strings' => $strings,
			);
		} finally {
			$reader->close();
			libxml_clear_errors();
			libxml_use_internal_errors( $previous );
		}
	}

	/**
	 * Delegates authorized verified bytes to the bounded local PDF component.
	 *
	 * @since 1.0.0
	 * @param string $bytes Bounded complete PDF bytes.
	 * @return array|WP_Error One-based UTF-8 pages or an explicit extraction error.
	 */
	private static function vwv_pdf( $bytes ) {
		if ( ! is_callable( array( 'VWV_PDF_Text', 'vwv_extract' ) ) ) {
			return new WP_Error( 'vwv_extract_dependency', __( 'The local PDF text extractor is unavailable.', 'vaultweave' ) );
		}
		return VWV_PDF_Text::vwv_extract( $bytes );
	}

	/**
	 * Reads source identity from an exact record without performing file I/O.
	 *
	 * @since 1.0.0
	 * @param array $record Exact current internal record.
	 * @return array|WP_Error Immutable version, primary member and stored hash.
	 */
	private static function vwv_index_source( array $record ) {
		$version = $record['current'] ?? null;
		if ( 'protected' !== ( $record['status'] ?? '' ) || ! is_string( $version ) || ! preg_match( '/^[a-f0-9]{24}$/D', $version ) || ! is_array( $record['versions'] ?? null ) ) {
			return new WP_Error( 'vwv_index_changed', __( 'The document changed during indexing. Rebuild its index.', 'vaultweave' ) );
		}
		$entry   = $record['versions'][ $version ] ?? null;
		$members = is_array( $entry ) ? ( $entry['members'] ?? null ) : null;
		if ( ! is_array( $entry ) || ( $entry['id'] ?? null ) !== $version || ! is_array( $members ) || ! array_is_list( $members ) || ! $members || ! is_array( $members[0] ) ) {
			return new WP_Error( 'vwv_index_changed', __( 'The document changed during indexing. Rebuild its index.', 'vaultweave' ) );
		}
		$member = $members[0];
		if ( ! is_string( $member['id'] ?? null ) || ! preg_match( '/^[a-f0-9]{24}$/D', $member['id'] ) || ! is_string( $member['sha256'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $member['sha256'] ) ) {
			return new WP_Error( 'vwv_index_changed', __( 'The document changed during indexing. Rebuild its index.', 'vaultweave' ) );
		}
		return array(
			'version'   => $version,
			'member_id' => $member['id'],
			'sha256'    => $member['sha256'],
		);
	}

	/**
	 * Creates an index bound to an immutable version, primary member and hash.
	 *
	 * Extraction and byte verification occur before the retryable pure record
	 * callback. Failed extraction can replace only its exact starting index.
	 *
	 * @since 1.0.0
	 * @param int $id File ID.
	 * @param int $actor Optional. Current actor ID. Default zero.
	 * @return array|WP_Error Saved index state or an extraction/transition error.
	 */
	public static function vwv_index( $id, $actor = 0 ) {
		return self::vwv_build_index( $id, $actor );
	}

	/**
	 * Builds the immediate or exact queued index through the same byte workflow.
	 *
	 * @since 1.0.0
	 * @param int           $id       Current managed file.
	 * @param int           $actor    Actual current actor or zero.
	 * @param array|null    $expected Optional queued immutable primary member.
	 * @param callable|null $live     Optional check of the actual worker claim.
	 * @return array|WP_Error Saved index state or explicit failure.
	 */
	private static function vwv_build_index( $id, $actor, ?array $expected = null, ?callable $live = null ) {
		$record = self::vwv_authorize( $id, $actor );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$current_actor = get_current_user_id();
		$source        = self::vwv_index_source( $record );
		$had_index     = array_key_exists( 'index', $record );
		$old_index     = $record['index'] ?? null;
		if ( null !== $expected && $expected !== $source ) {
			return self::vwv_index_changed();
		}
		$result = self::vwv_extract_source( $id, $actor, $expected );
		$failed = is_wp_error( $result );
		if ( $failed && is_wp_error( $source ) ) {
			return $result;
		}
		if ( $failed ) {
			$index = array_merge(
				$source,
				array(
					'status'  => 'failed',
					'error'   => $result->get_error_code(),
					'updated' => time(),
					'pages'   => array(),
				)
			);
		} else {
			$source  = array(
				'version'   => $result['version'],
				'member_id' => $result['member_id'],
				'sha256'    => $result['sha256'],
			);
			$current = VWV_File_Runtime::vwv_identity( $id );
			if ( is_wp_error( $current ) || ( $current['version'] ?? null ) !== $source['version'] || ( $current['id'] ?? null ) !== $source['member_id'] || ! is_string( $current['sha256'] ?? null ) || ! hash_equals( $current['sha256'], $source['sha256'] ) ) {
				return new WP_Error( 'vwv_index_changed', __( 'The document changed during indexing. Rebuild its index.', 'vaultweave' ) );
			}
			$verified = VWV_File_Services::vwv_verify_member( $id, $current['version'], $current['id'] );
			if ( is_wp_error( $verified ) ) {
				return $verified;
			}
			$index            = $result;
			$index['status']  = 'ready';
			$index['updated'] = time();
		}
		$authorized = self::vwv_authorize( $id, $current_actor );
		if ( is_wp_error( $authorized ) ) {
			return $authorized;
		}
		if ( null !== $expected && ( $source !== $expected || ! $live() || true !== VWV_Policy::vwv_check( $id, $current_actor ) ) ) {
			return self::vwv_index_changed();
		}
		$manager       = user_can( $current_actor, 'manage_vwv' );
		$own           = user_can( $current_actor, 'manage_own_vwv' );
		$compare_index = $failed || null !== $expected;
		$saved         = VWV_Store::vwv_mutate_record(
			$id,
			static function ( $candidate ) use ( $id, $source, $index, $current_actor, $manager, $own, $compare_index, $had_index, $old_index ) {
				if ( ( $candidate['id'] ?? null ) !== $id || ( ! $manager && ( ! $own || ( $candidate['owner'] ?? null ) !== $current_actor ) ) ) {
					return new WP_Error( 'vwv_document_permission', __( 'You cannot manage this file.', 'vaultweave' ) );
				}
				$identity = self::vwv_index_source( $candidate );
				if ( is_wp_error( $identity ) || $identity !== $source || ( $compare_index && ( array_key_exists( 'index', $candidate ) !== $had_index || ( $candidate['index'] ?? null ) !== $old_index ) ) ) {
					return new WP_Error( 'vwv_index_changed', __( 'The document changed during indexing. Rebuild its index.', 'vaultweave' ) );
				}
				return array( 'index' => $index );
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$authorized = self::vwv_authorize( $id, $current_actor );
		if ( is_wp_error( $authorized ) ) {
			return $authorized;
		}
		if ( self::vwv_index_source( $authorized ) !== $source || ( $authorized['index'] ?? null ) !== $index ) {
			return new WP_Error( 'vwv_index_changed', __( 'The document changed during indexing. Rebuild its index.', 'vaultweave' ) );
		}
		return $failed ? $result : $index;
	}

	/**
	 * Registers the authenticated one-file indexing worker.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register_index_jobs(): void {
		VWV_Jobs::vwv_register_handler(
			self::VWV_INDEX_JOB,
			self::vwv_prepare_index_job( ... ),
			self::vwv_execute_index_job( ... ),
			true,
			self::vwv_index_job_dispatchable( ... )
		);
	}

	/**
	 * Persists or reopens the canonical job for one exact current document.
	 *
	 * @since 1.0.0
	 * @param int $file Selected managed file.
	 * @return array|WP_Error Current manager-safe index and queue state.
	 */
	public static function vwv_queue_index( int $file ) {
		$scope = self::vwv_index_job_scope( $file );
		if ( is_wp_error( $scope ) ) {
			return $scope;
		}
		$status = self::vwv_index_job_status( $scope );
		if ( is_wp_error( $status ) || $status['job'] || in_array( $status['status'], array( 'indexed', 'unsupported' ), true ) ) {
			return $status;
		}

		$payload = $scope['payload'];
		$job     = VWV_Store::vwv_job( self::VWV_INDEX_JOB, $payload, self::vwv_index_job_key( $payload ) );
		if ( is_wp_error( $job ) ) {
			return $job;
		}
		$status = self::vwv_index_status( $file );
		if ( is_wp_error( $status ) ) {
			return $status;
		}
		return $status['job'] === $job ? $status : self::vwv_index_changed();
	}

	/**
	 * Reads the actual current index and exact requester-owned job without effects.
	 *
	 * @since 1.0.0
	 * @param int $file Selected managed file.
	 * @return array|WP_Error Current manager-safe index and queue state.
	 */
	public static function vwv_index_status( int $file ) {
		$scope = self::vwv_index_job_scope( $file );
		return is_wp_error( $scope ) ? $scope : self::vwv_index_job_status( $scope );
	}

	/**
	 * Runs only the current requester-owned job from an authenticated action.
	 *
	 * @since 1.0.0
	 * @param int $file Selected managed file.
	 * @param int $job  Exact canonical job.
	 * @return array|WP_Error Current manager-safe index and queue state.
	 */
	public static function vwv_run_index( int $file, int $job ) {
		$scope = self::vwv_index_job_scope( $file );
		if ( is_wp_error( $scope ) ) {
			return $scope;
		}
		$status = self::vwv_index_job_status( $scope );
		if ( is_wp_error( $status ) ) {
			return $status;
		}
		if ( $job < 1 || $status['job'] !== $job || null !== self::$vwv_index_request ) {
			return self::vwv_index_changed();
		}
		if ( ! $status['can_run'] ) {
			return $status;
		}

		self::$vwv_index_request = array(
			'job'     => $job,
			'payload' => $scope['payload'],
			'session' => $scope['session'],
		);
		try {
			$result = VWV_Jobs::vwv_run( $job );
		} finally {
			self::$vwv_index_request = null;
		}
		return is_wp_error( $result ) ? $result : self::vwv_index_status( $file );
	}

	/**
	 * Reads an authenticated manager's current protected primary document.
	 *
	 * @since 1.0.0
	 * @param int $file Selected managed file.
	 * @return array|WP_Error Request-local identity, current record and session.
	 */
	private static function vwv_index_job_scope( int $file ) {
		$actor   = get_current_user_id();
		$session = wp_get_session_token();
		if ( $actor < 1 || '' === $session || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) || ! current_user_can( 'manage_vwv' ) ) {
			return new WP_Error( 'vwv_index_job_authority', __( 'Sign in as a VaultWeave manager to use the indexing queue.', 'vaultweave' ) );
		}
		$record = self::vwv_authorize( $file, $actor );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$source = self::vwv_index_source( $record );
		if ( is_wp_error( $source ) || 'private' !== get_post_status( $file ) ) {
			return self::vwv_index_changed();
		}
		return array(
			'payload' => array(
				'actor' => $actor,
				'file'  => $file,
			) + $source,
			'record'  => $record,
			'session' => $session,
		);
	}

	/**
	 * Derives the existing registry's logical key for this typed document job.
	 *
	 * @since 1.0.0
	 * @param array $payload Actual requester and immutable source identity.
	 * @return string Deterministic job key.
	 */
	private static function vwv_index_job_key( array $payload ): string {
		return implode( ':', $payload );
	}

	/**
	 * Resolves the protected manager view from the actual current record and registry.
	 *
	 * @since 1.0.0
	 * @param array $scope Current requester and protected document.
	 * @return array|WP_Error Manager-safe view without payload or text.
	 */
	private static function vwv_index_job_status( array $scope ) {
		$payload = $scope['payload'];
		$state   = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$key = hash( 'sha256', self::VWV_INDEX_JOB . ':' . self::vwv_index_job_key( $payload ) );
		$job = $state['jobs'][ $key ] ?? 0;
		if ( ! is_array( $state['jobs'] ?? array() ) || ! is_int( $job ) || $job < 0 ) {
			return self::vwv_index_changed();
		}
		$operation = $job ? VWV_Jobs::vwv_status( $job, self::VWV_INDEX_JOB, $payload, true ) : array();
		if ( is_wp_error( $operation ) ) {
			return $operation;
		}
		$job_status = $operation['status'] ?? '';
		$status     = self::vwv_index_result( $scope['record'], $payload );
		if ( ! in_array( $status, array( 'indexed', 'unsupported' ), true ) ) {
			$status = match ( $job_status ) {
				'pending', 'blocked' => 'queued',
				'running' => 'indexing',
				'uncertain' => 'uncertain',
				'error', 'complete' => 'failed',
				default => $status,
			};
		}
		return array(
			'file'       => $payload['file'],
			'job'        => $job,
			'status'     => $status,
			'job_status' => $job_status,
			'can_run'    => true === ( $operation['due_now'] ?? false ),
		);
	}

	/**
	 * Identifies only recorded extraction outcomes for this exact current source.
	 *
	 * @since 1.0.0
	 * @param array $record  Current managed record.
	 * @param array $payload Exact queued or projected identity.
	 * @return string Current persisted index state.
	 */
	private static function vwv_index_result( array $record, array $payload ): string {
		$index = $record['index'] ?? null;
		if ( ! is_array( $index ) || ( $index['version'] ?? null ) !== $payload['version'] || ( $index['member_id'] ?? null ) !== $payload['member_id'] || ( $index['sha256'] ?? null ) !== $payload['sha256'] ) {
			return 'not_indexed';
		}
		if ( 'ready' === ( $index['status'] ?? null ) && is_array( $index['pages'] ?? null ) && $index['pages'] ) {
			return 'indexed';
		}
		return in_array( $index['error'] ?? null, array( 'vwv_extract_unsupported', 'vwv_extract_no_text', 'vwv_pdf_unsupported', 'vwv_pdf_encrypted', 'vwv_pdf_no_text' ), true ) && 'failed' === ( $index['status'] ?? null ) ? 'unsupported' : 'failed';
	}

	/**
	 * Checks the exact request-local dispatch without acquiring or changing a claim.
	 *
	 * @since 1.0.0
	 * @param array $payload Exact durable input.
	 * @param int   $job     Canonical job ID.
	 * @return bool Whether the authorized action selected this exact job.
	 */
	private static function vwv_index_job_dispatchable( array $payload, int $job ): bool {
		$request = self::$vwv_index_request;
		return null !== $request && $request['job'] === $job && $request['payload'] === $payload;
	}

	/**
	 * Validates the request, current source and the prepared native claim.
	 *
	 * @since 1.0.0
	 * @param array $payload Exact durable input.
	 * @param int   $job     Canonical job ID.
	 * @return array|WP_Error Validated input or closed prerequisite failure.
	 */
	private static function vwv_prepare_index_job( array $payload, int $job ) {
		if ( ! self::vwv_index_job_dispatchable( $payload, $job ) ) {
			return self::vwv_index_changed();
		}
		$scope = self::vwv_index_job_scope( $payload['file'] );
		if ( is_wp_error( $scope ) || $scope['payload'] !== $payload || self::$vwv_index_request['session'] !== $scope['session'] ) {
			return self::vwv_index_changed();
		}
		$size = $scope['record']['versions'][ $payload['version'] ]['members'][0]['size'] ?? null;
		if ( ! is_int( $size ) || $size < 1 || $size > self::VWV_MAX_INPUT ) {
			return new WP_Error( 'vwv_extract_size', __( 'Local extraction accepts nonempty files up to 16 MiB.', 'vaultweave' ) );
		}
		$status = VWV_Jobs::vwv_status( $job, self::VWV_INDEX_JOB, $payload );
		return ! is_wp_error( $status ) && 'running' === $status['status'] ? $payload : self::vwv_index_changed();
	}

	/**
	 * Builds or confirms one exact index while its authenticated claim is live.
	 *
	 * @since 1.0.0
	 * @param array $prepared Exact typed input confirmed at preparation.
	 * @param array $payload  Exact durable input.
	 * @param int   $job      Canonical job ID.
	 * @return bool Whether the current document reached a verified terminal result.
	 */
	private static function vwv_execute_index_job( array $prepared, array $payload, int $job ): bool {
		$live = static function () use ( $payload, $job ): bool {
			return self::vwv_index_job_dispatchable( $payload, $job ) && wp_get_session_token() === self::$vwv_index_request['session'] && get_current_user_id() === $payload['actor'] && current_user_can( 'manage_vwv' ) && VWV_Jobs::vwv_is_executing_identity( self::VWV_INDEX_JOB, $job, $payload );
		};
		if ( $prepared !== $payload || ! $live() || is_wp_error( self::vwv_prepare_index_job( $payload, $job ) ) ) {
			return false;
		}

		$file    = $payload['file'];
		$actor   = $payload['actor'];
		$current = self::vwv_index_job_scope( $file );
		if ( is_wp_error( $current ) || $current['payload'] !== $payload || ! $live() ) {
			return false;
		}
		if ( ! in_array( self::vwv_index_result( $current['record'], $payload ), array( 'indexed', 'unsupported' ), true ) ) {
			$source = array_intersect_key(
				$payload,
				array(
					'version'   => true,
					'member_id' => true,
					'sha256'    => true,
				)
			);
			self::vwv_build_index( $file, $actor, $source, $live );
		} else {
			$prepared_access = VWV_Commerce_Runtime::vwv_prepare_consumer( array( $file ) );
			$identity        = VWV_File_Runtime::vwv_identity( $file );
			if ( is_wp_error( $prepared_access ) || is_wp_error( $identity ) || $identity['version'] !== $payload['version'] || $identity['id'] !== $payload['member_id'] || $identity['sha256'] !== $payload['sha256'] ) {
				return false;
			}
		}
		$current = self::vwv_index_job_scope( $file );
		return ! is_wp_error( $current ) && $current['payload'] === $payload && $live() && true === VWV_Policy::vwv_check( $file, $actor ) && in_array( self::vwv_index_result( $current['record'], $payload ), array( 'indexed', 'unsupported' ), true );
	}

	/**
	 * Reports unavailable or changed scope without exposing the immutable input.
	 *
	 * @since 1.0.0
	 * @return WP_Error Changed index or operation scope.
	 */
	private static function vwv_index_changed(): WP_Error {
		return new WP_Error( 'vwv_index_changed', __( 'The document changed during indexing. Rebuild its index.', 'vaultweave' ) );
	}

	/**
	 * Returns authorized current-version literal search hits and PDF pages.
	 *
	 * @since 1.0.0
	 * @param string $query UTF-8 literal query of 2 to 160 bytes.
	 * @param array  $ids Optional. Bounded explicit file IDs; empty queries private files.
	 * @param int    $user_id Optional. Actual current user ID. Default zero.
	 * @param int    $page Optional. One-based default scope page. Default one.
	 * @return array|WP_Error Safe ID/title/page/snippet hits or an input error.
	 */
	public static function vwv_search( $query, array $ids = array(), $user_id = 0, $page = 1 ) {
		$coverage_incomplete = null;
		return self::vwv_search_index( $query, $ids, $user_id, $page, $coverage_incomplete );
	}

	/**
	 * Searches one admitted candidate and reports whether its content was unavailable.
	 *
	 * @since 1.0.0
	 * @param string $query UTF-8 literal query of 2 to 160 bytes.
	 * @param int    $id Exact candidate file ID from the filtered component scope.
	 * @param int    $user_id Optional. Actual current user ID. Default zero.
	 * @return array|WP_Error Safe hits and a generic coverage flag.
	 */
	public static function vwv_search_with_coverage( $query, int $id, $user_id = 0 ) {
		$coverage_incomplete = false;
		$hits                = self::vwv_search_index( $query, array( $id ), $user_id, 1, $coverage_incomplete );
		return is_wp_error( $hits ) ? $hits : array(
			'hits'                => $hits,
			'coverage_incomplete' => $coverage_incomplete,
		);
	}

	/**
	 * Searches exact current content and optionally records candidate index coverage.
	 *
	 * @since 1.0.0
	 * @param string    $query UTF-8 literal query.
	 * @param int[]     $ids Exact file scope, or the existing default when empty.
	 * @param int       $user_id Actual user ID, or zero to use the current user.
	 * @param int       $page One-based scope page.
	 * @param bool|null $coverage_incomplete Coverage output, or null to skip it.
	 * @return array|WP_Error Safe hits or the existing input error.
	 */
	private static function vwv_search_index( $query, array $ids, $user_id, $page, ?bool &$coverage_incomplete ) {
		$current = get_current_user_id();
		if ( ! is_string( $query ) || strlen( trim( $query ) ) < 2 || strlen( $query ) > 160 || 1 !== preg_match( '//u', $query ) || ! is_int( $user_id ) || ( $user_id && $user_id !== $current ) || count( $ids ) > 500 || ! is_int( $page ) || $page < 1 ) {
			return new WP_Error( 'vwv_search_query', __( 'Enter a valid search query and authorized search scope.', 'vaultweave' ) );
		}
		foreach ( $ids as $id ) {
			if ( ! is_int( $id ) || $id < 1 ) {
				return new WP_Error( 'vwv_search_scope', __( 'The search scope contains an invalid file.', 'vaultweave' ) );
			}
		}
		if ( ! $ids ) {
			$ids = get_posts(
				array(
					'post_type'      => 'vwv_file',
					'post_status'    => 'private',
					'posts_per_page' => 50,
					'paged'          => $page,
					'fields'         => 'ids',
					'orderby'        => 'ID',
					'order'          => 'ASC',
				)
			);
		}
		if ( is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_access' ) ) ) {
			$prepared = VWV_Commerce_Runtime::vwv_prepare_access( array_values( array_unique( $ids ) ) );
			if ( is_wp_error( $prepared ) ) {
				return $prepared;
			}
		}
		$hits = array();
		foreach ( array_unique( $ids ) as $id ) {
			if ( ! VWV_Policy::vwv_visible( $id, $current ) || true !== VWV_Policy::vwv_check( $id, $current ) ) {
				continue;
			}
			$record = VWV_Store::vwv_record( $id );
			if ( is_wp_error( $record ) ) {
				continue;
			}
			$index    = $record['index'] ?? array();
			$manifest = VWV_File_Runtime::vwv_identity( $id );
			if ( is_wp_error( $manifest ) ) {
				continue;
			}
			$status = self::vwv_index_result(
				$record,
				array(
					'version'   => $manifest['version'],
					'member_id' => $manifest['id'],
					'sha256'    => $manifest['sha256'],
				)
			);
			if ( 'indexed' !== $status ) {
				if ( false === $coverage_incomplete && 'unsupported' !== $status && $manifest['size'] > 0 && $manifest['size'] <= self::VWV_MAX_INPUT ) {
					$extension           = strtolower( pathinfo( $manifest['name'], PATHINFO_EXTENSION ) );
					$bounded_text        = $manifest['size'] <= self::VWV_MAX_TEXT && in_array( $extension, self::VWV_TEXT_EXTENSIONS, true );
					$coverage_incomplete = 'pdf' === $extension || in_array( $extension, self::VWV_OFFICE_EXTENSIONS, true ) || $bounded_text;
				}
				continue;
			}
			foreach ( $index['pages'] as $page => $text ) {
				if ( ! is_int( $page ) || $page < 1 || ! is_string( $text ) || strlen( $text ) > self::VWV_MAX_TEXT || 1 !== preg_match( '//u', $text ) ) {
					continue;
				}
				$position = mb_stripos( $text, trim( $query ), 0, 'UTF-8' );
				if ( false === $position ) {
					continue;
				}
				$hits[] = array(
					'id'            => $id,
					'title'         => $record['title'],
					'page'          => 'pdf_page' === ( $index['location_kind'] ?? '' ) ? (int) $page : 0,
					'part'          => (int) $page,
					'location_kind' => $index['location_kind'] ?? 'document_part',
					'format'        => $index['format'],
					'snippet'       => mb_substr( $text, max( 0, $position - 70 ), 240, 'UTF-8' ),
				);
				if ( count( $hits ) >= 50 ) {
					return $hits;
				}
			}
		}
		return $hits;
	}

	/**
	 * Recognizes only an empty or structurally valid checkout.
	 *
	 * @since 1.0.0
	 * @param mixed $lock Stored checkout state.
	 * @return bool Whether checkout can be interpreted safely.
	 */
	private static function vwv_valid_checkout( $lock ) {
		return is_array( $lock ) && ( array() === $lock || ( 2 === count( $lock ) && isset( $lock['actor'], $lock['expires'] ) && is_int( $lock['actor'] ) && $lock['actor'] > 0 && is_int( $lock['expires'] ) && $lock['expires'] > 0 ) );
	}

	/**
	 * Conditionally changes checkout state in an existing unambiguous record.
	 *
	 * @since 1.0.0
	 * @param int   $id File ID.
	 * @param array $expected Existing checkout state.
	 * @param array $next New checkout state.
	 * @return true|WP_Error Whether the exact state transition succeeded.
	 */
	private static function vwv_checkout_cas( $id, array $expected, array $next ) {
		$rows = get_post_meta( $id, '_vwv_record', false );
		if ( 1 !== count( $rows ) || ! is_array( $rows[0] ) || 1 !== ( $rows[0]['schema'] ?? 0 ) || ( $rows[0]['checkout'] ?? array() ) !== $expected ) {
			return new WP_Error( 'vwv_checkout_changed', __( 'The checkout changed. Reload before trying again.', 'vaultweave' ) );
		}
		if ( $expected === $next ) {
			return true;
		}
		$before            = $rows[0];
		$after             = $before;
		$after['checkout'] = $next;
		if ( true !== update_metadata( 'post', $id, '_vwv_record', wp_slash( $after ), $before ) ) {
			return new WP_Error( 'vwv_checkout_changed', __( 'The checkout changed. Reload before trying again.', 'vaultweave' ) );
		}
		return true;
	}

	/**
	 * Acquires or renews the actor's time-bounded replacement checkout.
	 *
	 * @since 1.0.0
	 * @param int $id File ID.
	 * @param int $seconds Optional. Lock duration 60 to 86400 seconds. Default 3600.
	 * @param int $actor Optional. Current actor ID. Default zero.
	 * @return array|WP_Error New checkout or an authorization/conflict error.
	 */
	public static function vwv_checkout( $id, $seconds = 3600, $actor = 0 ) {
		$record = self::vwv_authorize( $id, $actor );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		if ( ! is_int( $seconds ) || $seconds < 60 || $seconds > DAY_IN_SECONDS ) {
			return new WP_Error( 'vwv_checkout_duration', __( 'Choose a checkout duration between one minute and one day.', 'vaultweave' ) );
		}
		$old = $record['checkout'] ?? array();
		if ( ! self::vwv_valid_checkout( $old ) || ( ( $old['expires'] ?? 0 ) > time() && ( $old['actor'] ?? 0 ) !== get_current_user_id() ) ) {
			return new WP_Error( 'vwv_checkout_locked', __( 'Another editor has checked out this file.', 'vaultweave' ) );
		}
		$next  = array(
			'actor'   => get_current_user_id(),
			'expires' => time() + $seconds,
		);
		$saved = self::vwv_checkout_cas( $id, $old, $next );
		return is_wp_error( $saved ) ? $saved : $next;
	}

	/**
	 * Checks the current editor before any replacement bytes are published.
	 *
	 * @since 1.0.0
	 * @param int $id File ID.
	 * @param int $actor Optional. Current actor ID. Default zero.
	 * @return true|WP_Error Whether replacement may proceed.
	 */
	public static function vwv_can_replace( $id, $actor = 0 ) {
		$record = self::vwv_authorize( $id, $actor );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		return self::vwv_can_replace_record( $record );
	}

	/**
	 * Checks a checkout in an already authorized conditional-update candidate.
	 *
	 * This pure guard does not authorize access to a file. Its caller must check
	 * current ownership and capabilities against the same candidate separately.
	 *
	 * @since 1.0.0
	 * @param array $record Exact internal file record being conditionally updated.
	 * @return true|WP_Error Whether the current checkout permits replacement.
	 */
	public static function vwv_can_replace_record( array $record ) {
		$lock = $record['checkout'] ?? array();
		if ( ! self::vwv_valid_checkout( $lock ) || ( ( $lock['expires'] ?? 0 ) > time() && ( $lock['actor'] ?? 0 ) !== get_current_user_id() ) ) {
			return new WP_Error( 'vwv_checkout_locked', __( 'Release the other editor\'s checkout before replacing this file.', 'vaultweave' ) );
		}
		return true;
	}

	/**
	 * Releases the actor's checkout or an administrator-selected foreign lock.
	 *
	 * @since 1.0.0
	 * @param int  $id File ID.
	 * @param bool $force Optional. Explicit administrator release. Default false.
	 * @param int  $actor Optional. Current actor ID. Default zero.
	 * @return true|WP_Error Whether checkout is released.
	 */
	public static function vwv_release( $id, $force = false, $actor = 0 ) {
		$record = self::vwv_authorize( $id, $actor );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		if ( ! is_bool( $force ) || ( $force && ! user_can( get_current_user_id(), 'manage_vwv' ) ) ) {
			return new WP_Error( 'vwv_checkout_permission', __( 'Only an administrator can explicitly release another editor\'s checkout.', 'vaultweave' ) );
		}
		$old = $record['checkout'] ?? array();
		if ( ! self::vwv_valid_checkout( $old ) || ( ! $force && ( $old['expires'] ?? 0 ) > time() && ( $old['actor'] ?? 0 ) !== get_current_user_id() ) ) {
			return new WP_Error( 'vwv_checkout_locked', __( 'Another editor owns this checkout.', 'vaultweave' ) );
		}
		return $old ? self::vwv_checkout_cas( $id, $old, array() ) : true;
	}

	/**
	 * Saves a review date separately from publication and access expiry.
	 *
	 * @since 1.0.0
	 * @param int         $id File ID.
	 * @param array       $review Date and reviewer ID; enabled defaults true.
	 * @param int         $actor Optional. Current actor ID. Default zero.
	 * @param string|null $expected_revision Optional. Current review UUID or empty for no assignment.
	 * @return array|WP_Error Saved internal record or validation error.
	 */
	public static function vwv_save_review( $id, array $review, $actor = 0, $expected_revision = null ) {
		$record = self::vwv_authorize( $id, $actor );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		if ( null !== $expected_revision && ( ! is_string( $expected_revision ) || ( '' !== $expected_revision && ! preg_match( '/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/D', $expected_revision ) ) || '' === wp_get_session_token() ) ) {
			return new WP_Error( 'vwv_review_revision', __( 'Reload the current document review before saving.', 'vaultweave' ) );
		}
		$date     = $review['date'] ?? null;
		$reviewer = $review['reviewer'] ?? $record['owner'];
		$enabled  = $review['enabled'] ?? true;
		if ( array_diff( array_keys( $review ), array( 'date', 'reviewer', 'enabled' ) ) || ! self::vwv_valid_date( $date ) || ! is_int( $reviewer ) || $reviewer < 1 || ! get_userdata( $reviewer ) || ! is_bool( $enabled ) ) {
			return new WP_Error( 'vwv_review_input', __( 'Choose a valid review date and existing reviewer.', 'vaultweave' ) );
		}
		$next    = array(
			'date'     => $date,
			'reviewer' => $reviewer,
			'enabled'  => $enabled,
			'revision' => wp_generate_uuid4(),
			'queued'   => false,
		);
		$current = get_current_user_id();
		$session = wp_get_session_token();
		return VWV_Store::vwv_mutate_record(
			$id,
			static function ( $candidate ) use ( $next, $current, $session, $expected_revision ) {
				if ( get_current_user_id() !== $current || ( ! current_user_can( 'manage_vwv' ) && ( ( $candidate['owner'] ?? null ) !== $current || ! current_user_can( 'manage_own_vwv' ) ) ) || ! get_userdata( $next['reviewer'] ) ) {
					return new WP_Error( 'vwv_document_permission', __( 'You cannot manage this file.', 'vaultweave' ) );
				}
				if ( null !== $expected_revision && ( ( $candidate['review']['revision'] ?? '' ) !== $expected_revision || '' === $session || wp_get_session_token() !== $session ) ) {
					return new WP_Error( 'vwv_review_changed', __( 'The document review changed. Reload it before saving.', 'vaultweave' ) );
				}
				return array( 'review' => $next );
			}
		);
	}

	/**
	 * Queues due review reminders without changing publication or expiry.
	 *
	 * Internal cron/operator service; reminder execution must recheck revision,
	 * enabled state and current recipient before sending through workflows.
	 *
	 * @since 1.0.0
	 * @param array $ids Optional. Explicit IDs; empty scans a bounded batch.
	 * @param int   $offset Optional. Scan cursor advanced by the scheduler. Default zero.
	 * @return array File ID to queued job ID/error code, with no paths or text.
	 */
	public static function vwv_due_reviews( array $ids = array(), $offset = 0 ) {
		if ( ! ( current_user_can( 'manage_vwv' ) || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) ) {
			return array( 'error' => 'vwv_review_forbidden' );
		}
		if ( count( $ids ) > 100 || ! is_int( $offset ) || $offset < 0 ) {
			return array();
		}
		if ( ! $ids ) {
			$ids = get_posts(
				array(
					'post_type'      => 'vwv_file',
					'post_status'    => 'private',
					'posts_per_page' => 100,
					'offset'         => $offset,
					'fields'         => 'ids',
					'orderby'        => 'ID',
					'order'          => 'ASC',
				)
			);
		}
		$results = array();
		foreach ( $ids as $id ) {
			if ( ! is_int( $id ) || $id < 1 ) {
				continue;
			}
			$record = VWV_Store::vwv_record( $id );
			if ( is_wp_error( $record ) || 'protected' !== $record['status'] ) {
				continue;
			}
			$review = $record['review'] ?? array();
			if ( ! is_array( $review ) || true !== ( $review['enabled'] ?? false ) || ! self::vwv_valid_date( $review['date'] ?? null ) || $review['date'] > current_datetime()->format( 'Y-m-d' ) || ! isset( $review['revision'], $review['reviewer'] ) || ! is_string( $review['revision'] ) || ! is_int( $review['reviewer'] ) || ! get_userdata( $review['reviewer'] ) ) {
				continue;
			}
			$payload = array(
				'file'     => $id,
				'reviewer' => $review['reviewer'],
				'revision' => $review['revision'],
			);
			$job     = VWV_Store::vwv_job( 'document_review', $payload, $id . ':' . $review['revision'] );
			$status  = is_int( $job ) ? VWV_Jobs::vwv_status( $job, 'document_review', $payload ) : $job;
			if ( is_wp_error( $status ) || ! is_int( $job ) || $job < 1 ) {
				$results[ $id ] = is_wp_error( $status ) ? $status->get_error_code() : 'vwv_review_job';
				continue;
			}
			$saved          = VWV_Store::vwv_mutate_record(
				$id,
				static function ( $candidate ) use ( $review, $job, $payload ) {
					if ( 'protected' !== $candidate['status'] || ( $candidate['review'] ?? null ) !== $review || is_wp_error( VWV_Jobs::vwv_status( $job, 'document_review', $payload ) ) ) {
						return new WP_Error( 'vwv_review_changed', __( 'The review assignment changed before its queue receipt was saved.', 'vaultweave' ) );
					}
					$next           = $review;
					$next['queued'] = true;
					$next['job']    = $job;
					return array( 'review' => $next );
				}
			);
			$results[ $id ] = is_wp_error( $saved ) ? $saved->get_error_code() : $job;
		}
		return $results;
	}

	/**
	 * Computes the actual current byte digest and saves truthful integrity state.
	 *
	 * @since 1.0.0
	 * @param int $id File ID.
	 * @param int $actor Optional. Current actor ID. Default zero.
	 * @return array|WP_Error Authorized integrity result or persistence error.
	 */
	public static function vwv_integrity( $id, $actor = 0 ) {
		$record = self::vwv_authorize( $id, $actor );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$verified = VWV_File_Services::vwv_verify_member( $id, '', '', array(), true );
		$result   = array(
			'status'   => 'unavailable',
			'checked'  => time(),
			'expected' => '',
			'actual'   => '',
			'version'  => '',
		);
		if ( is_wp_error( $verified ) ) {
			$result['reason'] = $verified->get_error_code();
		} else {
			$result['expected'] = $verified['sha256'];
			$result['actual']   = $verified['sha256'];
			$result['version']  = $verified['version'];
			$result['status']   = 'verified';
		}
		$saved = VWV_Store::vwv_save_record( $id, array( 'integrity' => $result ) );
		return is_wp_error( $saved ) ? $saved : $result;
	}

	/**
	 * Observes the existing nonsecret HTTP boundary without changing files.
	 *
	 * @since 1.0.0
	 * @return string Safe finding code; empty means current HTTP denial observed.
	 */
	private static function vwv_boundary_finding() {
		if ( ! is_file( VWV_Vault::vwv_root() . '/vwv-boundary.txt' ) ) {
			return 'boundary_probe_missing';
		}
		$response = wp_remote_get(
			content_url( '/vaultweave-private/vwv-boundary.txt' ),
			array(
				'timeout'             => 10,
				'redirection'         => 0,
				'limit_response_size' => 4096,
			)
		);
		if ( is_wp_error( $response ) ) {
			return 'boundary_unavailable';
		}
		$status = wp_remote_retrieve_response_code( $response );
		if ( ! in_array( $status, array( 403, 404 ), true ) || str_contains( wp_remote_retrieve_body( $response ), 'VaultWeave nonsecret boundary probe' ) ) {
			return 'boundary_not_denied';
		}
		return '';
	}

	/**
	 * Reports actionable local health without revealing internal source paths.
	 *
	 * @since 1.0.0
	 * @param array $ids Explicit bounded file IDs, at most 100.
	 * @param int   $actor Optional. Current actor ID. Default zero.
	 * @param bool  $check_boundary Whether to observe the separate HTTP boundary.
	 * @return array|WP_Error Per-file safe findings or an input error.
	 */
	public static function vwv_health( array $ids, $actor = 0, bool $check_boundary = true ) {
		if ( count( $ids ) > 100 ) {
			return new WP_Error( 'vwv_health_scope', __( 'Check no more than 100 files at once.', 'vaultweave' ) );
		}
		foreach ( $ids as $id ) {
			if ( ! is_int( $id ) || $id < 1 ) {
				return new WP_Error( 'vwv_health_scope', __( 'The health scope contains an invalid file.', 'vaultweave' ) );
			}
		}
		$results  = array();
		$boundary = null;
		foreach ( $ids as $id ) {
			$integrity = self::vwv_integrity( $id, $actor );
			if ( is_wp_error( $integrity ) ) {
				$results[ $id ] = array(
					'status' => 'unavailable',
					'reason' => $integrity->get_error_code(),
				);
				continue;
			}
			$record = self::vwv_authorize( $id, $actor );
			if ( is_wp_error( $record ) || 'vwv_file_services_permission' === ( $integrity['reason'] ?? '' ) ) {
				$results[ $id ] = array( 'status' => 'unavailable' );
				continue;
			}
			$findings = array();
			if ( $check_boundary && null === $boundary ) {
				$boundary = self::vwv_boundary_finding();
			}
			if ( null !== $boundary && '' !== $boundary ) {
				$findings[] = $boundary;
			}
			$members = $record['versions'][ $record['current'] ?? '' ]['members'] ?? array();
			foreach ( $members as $member ) {
				if ( isset( $member['original'] ) && is_string( $member['original'] ) && is_file( $member['original'] ) ) {
					$findings[] = 'source_copy_present';
					break;
				}
			}
			$verified = 'verified' === $integrity['status'] && ( $record['current'] ?? '' ) === $integrity['version'];
			if ( ! $verified ) {
				$findings[] = $integrity['reason'] ?? 'unavailable';
			}
			if ( 'protected' !== ( $record['status'] ?? '' ) ) {
				$findings[] = 'protection_not_verified';
			}
			$primary = $members[0]['name'] ?? '';
			if ( is_string( $primary ) && in_array( strtolower( pathinfo( $primary, PATHINFO_EXTENSION ) ), self::VWV_OFFICE_EXTENSIONS, true ) && ( ! class_exists( 'ZipArchive' ) || ! class_exists( 'XMLReader' ) ) ) {
				$findings[] = 'office_extraction_dependency';
			}
			if ( 'failed' === ( $record['index']['status'] ?? '' ) ) {
				$findings[] = 'index_failed';
			}
			$results[ $id ] = array(
				'status'    => $findings ? 'attention' : 'verified',
				'findings'  => $findings,
				'integrity' => $verified ? 'verified' : 'unavailable',
			);
		}
		return $results;
	}
	/**
	 * Extracts original supported formats within the verified reader lifetime.
	 *
	 * @since 1.0.0
	 * @param array $manifest Internal verified plaintext manifest.
	 * @return array|WP_Error Actual extracted text or supported-format failure.
	 */
	private static function vwv_extract_manifest( array $manifest ) {
		$extension = strtolower( pathinfo( $manifest['name'], PATHINFO_EXTENSION ) );
		if ( in_array( $extension, self::VWV_OFFICE_EXTENSIONS, true ) ) {
			$verified = self::vwv_read( $manifest );
			if ( is_wp_error( $verified ) ) {
				return $verified;
			}
			$result   = self::vwv_office( $manifest, $extension );
			$verified = self::vwv_read( $manifest );
			if ( is_wp_error( $verified ) ) {
				return $verified;
			}
		} else {
			$bytes = self::vwv_read( $manifest );
			if ( is_wp_error( $bytes ) ) {
				return $bytes;
			}
			if ( 'pdf' === $extension ) {
				$result = self::vwv_pdf( $bytes );
			} elseif ( in_array( $extension, self::VWV_TEXT_EXTENSIONS, true ) && 1 === preg_match( '//u', $bytes ) && false === strpos( $bytes, "\0" ) ) {
				$result = array(
					'format' => $extension,
					'pages'  => array( 1 => $bytes ),
				);
			} else {
				return new WP_Error( 'vwv_extract_unsupported', __( 'This file is not a supported UTF-8 text or local document format.', 'vaultweave' ) );
			}
		}
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$total = 0;
		foreach ( $result['pages'] as $page => $text ) {
			if ( 1 !== preg_match( '//u', $text ) ) {
				return new WP_Error( 'vwv_extract_encoding', __( 'The document text encoding is unsupported.', 'vaultweave' ) );
			}
			$text   = preg_replace( '/[\x00-\x08\x0B\x0C\x0E-\x1F]/u', ' ', $text );
			$total += strlen( $text );
			if ( $total > self::VWV_MAX_TEXT ) {
				return new WP_Error( 'vwv_extract_limit', __( 'The extracted document exceeds the 2 MiB text limit.', 'vaultweave' ) );
			}
			$result['pages'][ $page ] = trim( $text );
		}
		if ( ! trim( implode( '', $result['pages'] ) ) ) {
			return new WP_Error( 'vwv_extract_no_text', __( 'No readable text was extracted; scanned documents require OCR.', 'vaultweave' ) );
		}
		$result['location_kind'] = 'pdf' === $extension ? 'pdf_page' : 'document_part';
		$result['version']       = $manifest['version'];
		$result['member_id']     = $manifest['id'];
		$result['sha256']        = $manifest['sha256'];
		return $result;
	}

	/**
	 * Resolves actual current due owner/reviewer recipients without granting bytes.
	 *
	 * @since 1.0.0
	 * @param int    $file Actual native file ID.
	 * @param string $revision Exact persisted review revision.
	 * @return array|WP_Error Current safe recipients, quiet stale revision or failure.
	 */
	public static function vwv_review_payload( int $file, string $revision ) {
		if ( ! current_user_can( 'manage_vwv' ) && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return new WP_Error( 'vwv_review_permission', __( 'You cannot execute document review reminders.', 'vaultweave' ) );
		}
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $record ) ) {
			return array( 'quiet' => true );
		}
		$review = $record['review'] ?? null;
		if ( 'protected' !== $record['status'] || ! is_array( $review ) || ( $review['revision'] ?? null ) !== $revision || true !== ( $review['enabled'] ?? null ) || ! self::vwv_valid_date( $review['date'] ?? null ) || $review['date'] > current_datetime()->format( 'Y-m-d' ) || ! is_int( $review['reviewer'] ?? null ) || $review['reviewer'] < 1 ) {
			return array( 'quiet' => true );
		}
		$recipients = array();
		$emails     = array();
		foreach ( array_unique( array( $record['owner'], $review['reviewer'] ) ) as $user ) {
			$account = get_userdata( $user );
			if ( ! $account || ! is_email( $account->user_email ) || isset( $emails[ strtolower( $account->user_email ) ] ) ) {
				continue;
			}
			$public                                       = VWV_Policy::vwv_public_record( $file, $user );
			$recipients[]                                 = array(
				'user'      => $user,
				'recipient' => $account->user_email,
				'title'     => is_wp_error( $public ) ? '' : $public['title'],
				'url'       => is_wp_error( $public ) ? '' : VWV_Delivery::vwv_url( $file ),
			);
			$emails[ strtolower( $account->user_email ) ] = true;
		}
		return array(
			'quiet'      => ! $recipients,
			'file'       => $file,
			'revision'   => $revision,
			'date'       => $review['date'],
			'binding'    => hash( 'sha256', maybe_serialize( array( $record['owner'], $review['reviewer'], $revision, $review['date'], $review['enabled'] ) ) ),
			'recipients' => $recipients,
		);
	}
}
