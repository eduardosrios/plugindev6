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
		return VWV_Store::vwv_save_record( $id, array( 'fields' => array_merge( $existing, $clean ) ) );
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
		$record = self::vwv_authorize( $id, $actor );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$manifest = VWV_Vault::vwv_current( $id );
		if ( is_wp_error( $manifest ) ) {
			return $manifest;
		}
		$extension = strtolower( pathinfo( $manifest['name'], PATHINFO_EXTENSION ) );
		if ( in_array( $extension, array( 'docx', 'xlsx', 'pptx', 'odt', 'ods', 'odp' ), true ) ) {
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
			} elseif ( in_array( $extension, array( 'txt', 'csv', 'md' ), true ) && 1 === preg_match( '//u', $bytes ) && false === strpos( $bytes, "\0" ) ) {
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
		$result['version']       = $manifest['id'];
		$result['sha256']        = $manifest['sha256'];
		return $result;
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
	 * Parses a deliberately narrow classic PDF text subset.
	 *
	 * Supports flat page trees, generation-zero direct content streams,
	 * literal-string Tj/TJ text and Latin-1/WinAnsi.
	 * Encryption, font maps, compressed/object streams and complex strings fail.
	 *
	 * @since 1.0.0
	 * @param string $bytes Bounded complete PDF bytes.
	 * @return array|WP_Error Ordered text pages or an explicit unsupported error.
	 */
	private static function vwv_pdf( $bytes ) {
		if ( ! preg_match( '/^%PDF-1\.[0-7]/', $bytes ) || preg_match( '#/(Encrypt|ObjStm|XRef|ToUnicode|FontFile|Differences|Identity-H|Identity-V|Type0|Type3|MacRomanEncoding|MacExpertEncoding)\b#', $bytes ) ) {
			return new WP_Error( 'vwv_pdf_unsupported', __( 'This PDF requires a more capable local text extractor.', 'vaultweave' ) );
		}
		preg_match_all( '/(?:^|[\r\n])([0-9]+) 0 obj\b(.*?)endobj/s', $bytes, $matches, PREG_SET_ORDER );
		$objects = array();
		foreach ( $matches as $match ) {
			if ( isset( $objects[ $match[1] ] ) ) {
				return new WP_Error( 'vwv_pdf_unsupported', __( 'Incremental PDF revisions are not supported by local extraction.', 'vaultweave' ) );
			}
			$objects[ $match[1] ] = $match[2];
		}
		$font_found = false;
		foreach ( $objects as $object ) {
			if ( preg_match( '#/Type\s*/Font\b#', $object ) ) {
				$font_found = true;
				if ( ! preg_match( '#/Subtype\s*/Type1\b#', $object ) || ! preg_match( '#/BaseFont\s*/(?:Helvetica(?:-BoldOblique|-Oblique|-Bold)?|Times-(?:Roman|BoldItalic|Italic|Bold)|Courier(?:-BoldOblique|-Oblique|-Bold)?)\b#', $object ) || ! preg_match( '#/Encoding\s*/WinAnsiEncoding\b#', $object ) ) {
					return new WP_Error( 'vwv_pdf_encoding', __( 'The PDF font encoding is outside the supported local subset.', 'vaultweave' ) );
				}
			}
			if ( preg_match( '#/Subtype\s*/Form\b#', $object ) ) {
				return new WP_Error( 'vwv_pdf_unsupported', __( 'PDF form text streams require another local extractor.', 'vaultweave' ) );
			}
		}
		if ( ! $font_found ) {
			return new WP_Error( 'vwv_pdf_encoding', __( 'No supported PDF text font was found.', 'vaultweave' ) );
		}
		$order = array();
		foreach ( $objects as $object ) {
			if ( preg_match( '#/Type\s*/Pages\b#', $object ) && preg_match( '#/Kids\s*\[([^\]]+)\]#s', $object, $kids ) ) {
				if ( $order ) {
					return new WP_Error( 'vwv_pdf_unsupported', __( 'Nested PDF page trees require another local extractor.', 'vaultweave' ) );
				}
				preg_match_all( '/([0-9]+) 0 R/', $kids[1], $refs );
				$order = $refs[1];
			}
		}
		if ( ! $order || count( $order ) > 500 || count( $order ) !== count( array_unique( $order ) ) ) {
			return new WP_Error( 'vwv_pdf_unsupported', __( 'The PDF page order is unsupported or invalid.', 'vaultweave' ) );
		}
		$pages = array();
		foreach ( $order as $page_id ) {
			$page = $objects[ $page_id ] ?? '';
			if ( ! preg_match( '#/Type\s*/Page\b#', $page ) || ! preg_match( '#/Contents\s+([0-9]+) 0 R#', $page, $ref ) || ! isset( $objects[ $ref[1] ] ) ) {
				return new WP_Error( 'vwv_pdf_unsupported', __( 'The PDF has an unsupported page content structure.', 'vaultweave' ) );
			}
			$object = $objects[ $ref[1] ];
			if ( ! preg_match( '#/Length\s+([0-9]+)\s*(?:/[^>]+)?>>\s*stream(?:\r\n|\n|\r)#', $object, $stream, PREG_OFFSET_CAPTURE ) || preg_match( '#/Length\s+[0-9]+\s+[0-9]+\s+R#', $object ) ) {
				return new WP_Error( 'vwv_pdf_unsupported', __( 'The PDF stream must have a direct supported length.', 'vaultweave' ) );
			}
			$length  = (int) $stream[1][0];
			$offset  = $stream[0][1] + strlen( $stream[0][0] );
			$content = substr( $object, $offset, $length );
			if ( strlen( $content ) !== $length || ! preg_match( '/^\s*endstream\s*$/D', substr( $object, $offset + $length ) ) ) {
				return new WP_Error( 'vwv_pdf_unsupported', __( 'The PDF content stream is incomplete.', 'vaultweave' ) );
			}
			if ( preg_match( '#/Filter\\b#', $object ) ) {
				return new WP_Error( 'vwv_pdf_unsupported', __( 'Compressed PDF text requires another local extractor.', 'vaultweave' ) );
			}
			$text = self::vwv_pdf_text( $content );
			if ( is_wp_error( $text ) ) {
				return $text;
			}
			$pages[ count( $pages ) + 1 ] = $text;
		}
		return array(
			'format' => 'pdf-classic-subset',
			'pages'  => $pages,
		);
	}

	/**
	 * Extracts explicit literal PDF text operations without guessing encodings.
	 *
	 * @since 1.0.0
	 * @param string $content Decoded content stream.
	 * @return string|WP_Error Plain UTF-8 text or unsupported-syntax error.
	 */
	private static function vwv_pdf_text( $content ) {
		if ( preg_match( '/(?<![<])<[0-9a-f\s]+>(?!>)/i', $content ) || preg_match( '/\\\\[0-7]{1,3}/', $content ) || preg_match( '/\\\\[\r\n]/', $content ) ) {
			return new WP_Error( 'vwv_pdf_text', __( 'Hexadecimal, octal or continued PDF strings require another extractor.', 'vaultweave' ) );
		}
		$pattern = '/\((?:\\\\.|[^()\\\\])*\)\s*Tj|\[(?:\s*-?[0-9.]+\s*|\((?:\\\\.|[^()\\\\])*\))*\]\s*TJ/s';
		preg_match_all( $pattern, $content, $operations );
		$unparsed = preg_replace( $pattern, '', $content );
		if ( preg_match( '/\b(?:Tj|TJ)\b|[\'"]/', $unparsed ) ) {
			return new WP_Error( 'vwv_pdf_text', __( 'The PDF contains unsupported text operations.', 'vaultweave' ) );
		}
		$text = '';
		foreach ( $operations[0] as $operation ) {
			preg_match_all( '/\(((?:\\\\.|[^()\\\\])*)\)/s', $operation, $strings );
			foreach ( $strings[1] as $string ) {
				$string = strtr(
					$string,
					array(
						'\n'   => "\n",
						'\r'   => "\r",
						'\t'   => "\t",
						'\b'   => ' ',
						'\f'   => ' ',
						'\('   => '(',
						'\)'   => ')',
						'\\\\' => '\\',
					)
				);
				if ( false !== strpos( $string, "\0" ) ) {
					return new WP_Error( 'vwv_pdf_encoding', __( 'The PDF uses an unsupported font encoding.', 'vaultweave' ) );
				}
				$text .= mb_convert_encoding( $string, 'UTF-8', 'Windows-1252' );
			}
			$text .= "\n";
		}
		if ( ! $operations[0] && preg_match( '/\bBT\b/', $content ) ) {
			return new WP_Error( 'vwv_pdf_text', __( 'The PDF text operators are unsupported.', 'vaultweave' ) );
		}
		return $text;
	}

	/**
	 * Creates an index bound to an immutable version and byte hash.
	 *
	 * @since 1.0.0
	 * @param int $id File ID.
	 * @param int $actor Optional. Current actor ID. Default zero.
	 * @return array|WP_Error Saved index state or an extraction error.
	 */
	public static function vwv_index( $id, $actor = 0 ) {
		$record = self::vwv_authorize( $id, $actor );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$result = self::vwv_extract( $id, $actor );
		if ( is_wp_error( $result ) ) {
			VWV_Store::vwv_save_record(
				$id,
				array(
					'index' => array(
						'status'  => 'failed',
						'error'   => $result->get_error_code(),
						'updated' => time(),
						'pages'   => array(),
					),
				)
			);
			return $result;
		}
		$current = VWV_Vault::vwv_current( $id );
		if ( is_wp_error( $current ) || $current['id'] !== $result['version'] || ! hash_equals( $current['sha256'], $result['sha256'] ) ) {
			return new WP_Error( 'vwv_index_changed', __( 'The document changed during indexing. Rebuild its index.', 'vaultweave' ) );
		}
		$result['status']  = 'ready';
		$result['updated'] = time();
		$saved             = VWV_Store::vwv_save_record( $id, array( 'index' => $result ) );
		return is_wp_error( $saved ) ? $saved : $saved['index'];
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
		$hits = array();
		foreach ( array_unique( $ids ) as $id ) {
			if ( ! VWV_Policy::vwv_visible( $id, $current ) || true !== VWV_Policy::vwv_check( $id, $current, array( 'intent' => 'search' ) ) ) {
				continue;
			}
			$record = VWV_Store::vwv_record( $id );
			if ( is_wp_error( $record ) ) {
				continue;
			}
			$index    = $record['index'] ?? array();
			$manifest = VWV_Vault::vwv_current( $id );
			if ( ! is_array( $index ) || 'ready' !== ( $index['status'] ?? '' ) || is_wp_error( $manifest ) || ( $index['version'] ?? '' ) !== $manifest['id'] || ( $index['sha256'] ?? '' ) !== $manifest['sha256'] || ! is_array( $index['pages'] ?? null ) ) {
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
	 * @param int   $id File ID.
	 * @param array $review Date and reviewer ID; enabled defaults true.
	 * @param int   $actor Optional. Current actor ID. Default zero.
	 * @return array|WP_Error Saved internal record or validation error.
	 */
	public static function vwv_save_review( $id, array $review, $actor = 0 ) {
		$record = self::vwv_authorize( $id, $actor );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$date     = $review['date'] ?? null;
		$reviewer = $review['reviewer'] ?? $record['owner'];
		$enabled  = $review['enabled'] ?? true;
		if ( array_diff( array_keys( $review ), array( 'date', 'reviewer', 'enabled' ) ) || ! self::vwv_valid_date( $date ) || ! is_int( $reviewer ) || $reviewer < 1 || ! get_userdata( $reviewer ) || ! is_bool( $enabled ) ) {
			return new WP_Error( 'vwv_review_input', __( 'Choose a valid review date and existing reviewer.', 'vaultweave' ) );
		}
		$next = array(
			'date'     => $date,
			'reviewer' => $reviewer,
			'enabled'  => $enabled,
			'revision' => wp_generate_uuid4(),
			'queued'   => false,
		);
		return VWV_Store::vwv_save_record( $id, array( 'review' => $next ) );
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
			if ( is_wp_error( $record ) ) {
				continue;
			}
			$review = $record['review'] ?? array();
			if ( ! is_array( $review ) || true !== ( $review['enabled'] ?? false ) || true === ( $review['queued'] ?? false ) || ! self::vwv_valid_date( $review['date'] ?? null ) || $review['date'] > current_datetime()->format( 'Y-m-d' ) || ! isset( $review['revision'], $review['reviewer'] ) || ! is_string( $review['revision'] ) || ! is_int( $review['reviewer'] ) || ! get_userdata( $review['reviewer'] ) ) {
				continue;
			}
			$job = VWV_Store::vwv_job(
				'document_review',
				array(
					'file'     => $id,
					'reviewer' => $review['reviewer'],
					'revision' => $review['revision'],
				),
				$id . ':' . $review['revision']
			);
			if ( is_wp_error( $job ) ) {
				$results[ $id ] = $job->get_error_code();
				continue;
			}
			$review['queued'] = true;
			$saved            = VWV_Store::vwv_save_record( $id, array( 'review' => $review ) );
			$results[ $id ]   = is_wp_error( $saved ) ? $saved->get_error_code() : $job;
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
		$manifest = VWV_Vault::vwv_current( $id );
		$result   = array(
			'status'   => 'unavailable',
			'checked'  => time(),
			'expected' => '',
			'actual'   => '',
			'version'  => '',
		);
		if ( is_wp_error( $manifest ) ) {
			$result['reason'] = $manifest->get_error_code();
		} else {
			$result['expected'] = $manifest['sha256'];
			$result['version']  = $manifest['id'];
			try {
				$file    = new SplFileObject( $manifest['absolute_path'], 'rb' );
				$context = hash_init( 'sha256' );
				$size    = $file->getSize();
				$read    = 0;
				while ( ! $file->eof() ) {
					$chunk = $file->fread( 65536 );
					if ( false === $chunk || ( '' === $chunk && ! $file->eof() ) || strlen( $chunk ) > $size - $read ) {
						$result['reason'] = 'vwv_integrity_read';
						break;
					}
					$read += strlen( $chunk );
					hash_update( $context, $chunk );
				}
				if ( $read !== $size || isset( $result['reason'] ) ) {
					$result['reason'] = 'vwv_integrity_read';
				} else {
					$result['actual'] = hash_final( $context );
					$result['status'] = hash_equals( $result['expected'], $result['actual'] ) ? 'verified' : 'changed';
				}
			} catch ( RuntimeException $error ) {
				$result['reason'] = 'vwv_integrity_read';
			}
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
	 * @return array|WP_Error Per-file safe findings or an input error.
	 */
	public static function vwv_health( array $ids, $actor = 0 ) {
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
			$record   = VWV_Store::vwv_record( $id );
			$findings = array();
			if ( null === $boundary ) {
				$boundary = self::vwv_boundary_finding();
			}
			if ( '' !== $boundary ) {
				$findings[] = $boundary;
			}
			if ( ! is_wp_error( $record ) ) {
				$members = $record['versions'][ $record['current'] ?? '' ]['members'] ?? array();
				foreach ( $members as $member ) {
					if ( isset( $member['original'] ) && is_string( $member['original'] ) && is_file( $member['original'] ) ) {
						$findings[] = 'source_copy_present';
						break;
					}
				}
			}
			if ( 'verified' !== $integrity['status'] ) {
				$findings[] = $integrity['status'];
			}
			if ( ! is_wp_error( $record ) && 'protected' !== ( $record['status'] ?? '' ) ) {
				$findings[] = 'protection_not_verified';
			}
			if ( ! class_exists( 'ZipArchive' ) || ! class_exists( 'XMLReader' ) ) {
				$findings[] = 'office_extraction_dependency';
			}
			if ( ! is_wp_error( $record ) && 'failed' === ( $record['index']['status'] ?? '' ) ) {
				$findings[] = 'index_failed';
			}
			$results[ $id ] = array(
				'status'    => $findings ? 'attention' : 'verified',
				'findings'  => $findings,
				'integrity' => $integrity['status'],
			);
		}
		return $results;
	}
}
