<?php
/**
 * Bounded native PDF text extraction without executing document content.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Parses an explicit local PDF subset into genuine ordered page text.
 *
 * This component receives verified bytes; callers retain authorization and source
 * integrity checks. It does not repair malformed PDFs or perform OCR/layout.
 *
 * @since 1.0.0
 */
final class VWV_PDF_Text {

	/**
	 * Complete source bytes.
	 *
	 * @since 1.0.0
	 * @var string
	 */
	private $vwv_bytes = '';

	/**
	 * Authoritative cross-reference entries.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private $vwv_xref = array();

	/**
	 * Resolved object cache.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private $vwv_objects = array();

	/**
	 * Objects currently resolving, to reject cycles.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private $vwv_loading = array();

	/**
	 * Decoded stream cache and cumulative budget.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private $vwv_streams = array();

	/**
	 * Cumulative decoded bytes.
	 *
	 * @since 1.0.0
	 * @var int
	 */
	private $vwv_decoded = 0;

	/**
	 * Consumed parser operations.
	 *
	 * @since 1.0.0
	 * @var int
	 */
	private $vwv_tokens = 0;

	/**
	 * Request-local soft deadline.
	 *
	 * @since 1.0.0
	 * @var float
	 */
	private $vwv_deadline = 0.0;

	/**
	 * Allocator usage before parsing, for a 32 MiB additional-memory soft guard.
	 *
	 * @since 1.0.0
	 * @var int
	 */
	private $vwv_memory = 0;

	/**
	 * Number of generated UTF-8 bytes, including repeated form invocations.
	 *
	 * @since 1.0.0
	 * @var int
	 */
	private $vwv_text_bytes = 0;

	/**
	 * Parsed fonts keyed by indirect object identity.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private $vwv_fonts = array();

	/**
	 * Whether this PDF 1.x document may use bare standard Type 1 fonts.
	 *
	 * @since 1.0.0
	 * @var bool
	 */
	private $vwv_builtin_type1 = false;

	/**
	 * Extracts immutable authorized bytes using a bounded native subset.
	 *
	 * @since 1.0.0
	 * @param string $bytes Complete verified PDF bytes, at most 16 MiB.
	 * @return array|WP_Error One-based UTF-8 pages or explicit failure.
	 */
	public static function vwv_extract( $bytes ) {
		if ( ! is_string( $bytes ) || strlen( $bytes ) < 16 || strlen( $bytes ) > 16777216 || ! preg_match( '/^%PDF-(?:1\.[0-7]|2\.0)(?:\r|\n)/', $bytes ) ) {
			return new WP_Error( 'vwv_pdf_input', __( 'Use a complete PDF of at most 16 MiB.', 'vaultweave' ) );
		}
		if ( ! function_exists( 'mb_check_encoding' ) || ! function_exists( 'mb_convert_encoding' ) ) {
			return new WP_Error( 'vwv_pdf_dependency', __( 'PDF extraction requires the native mbstring extension.', 'vaultweave' ) );
		}
		$parser               = new self();
		$parser->vwv_bytes    = $bytes;
		$parser->vwv_deadline = microtime( true ) + 5.0;
		$parser->vwv_memory   = memory_get_usage( true );
		try {
			return $parser->vwv_document();
		} catch ( RuntimeException $error ) {
			$messages = array(
				'malformed'   => __( 'The PDF structure is malformed or ambiguous.', 'vaultweave' ),
				'unsupported' => __( 'This PDF uses a structure outside the supported local extraction subset.', 'vaultweave' ),
				'encrypted'   => __( 'Encrypted PDFs are not supported by local text extraction.', 'vaultweave' ),
				'encoding'    => __( 'A PDF font or character mapping cannot be extracted faithfully.', 'vaultweave' ),
				'compression' => __( 'A PDF compressed stream is invalid or exceeds its decoding limit.', 'vaultweave' ),
				'limit'       => __( 'The PDF exceeds a bounded local extraction resource limit.', 'vaultweave' ),
				'no_text'     => __( 'No readable PDF text was found. Image-only documents require OCR.', 'vaultweave' ),
			);
			$code     = $error->getMessage();
			return new WP_Error( 'vwv_pdf_' . ( isset( $messages[ $code ] ) ? $code : 'malformed' ), $messages[ $code ] ?? $messages['malformed'] );
		}
	}

	/**
	 * Enforces operation and soft elapsed-time budgets.
	 *
	 * @since 1.0.0
	 * @throws RuntimeException When a resource budget is exhausted.
	 */
	private function vwv_budget() {
		++$this->vwv_tokens;
		if ( $this->vwv_tokens > 300000 || microtime( true ) > $this->vwv_deadline || ( $this->vwv_memory && memory_get_usage( true ) - $this->vwv_memory > 33554432 ) ) {
			throw new RuntimeException( 'limit' );
		}
	}

	/**
	 * Skips PDF whitespace and comments within a bounded string.
	 *
	 * @since 1.0.0
	 * @param string $source Lexical source.
	 * @param int    $cursor Current offset, updated in place.
	 */
	private function vwv_space( $source, &$cursor ) {
		$length = strlen( $source );
		while ( $cursor < $length ) {
			if ( false !== strpos( "\0\t\n\f\r ", $source[ $cursor ] ) ) {
				++$cursor;
			} elseif ( '%' === $source[ $cursor ] ) {
				$cursor += strcspn( $source, "\r\n", $cursor );
			} else {
				break;
			}
		}
	}

	/**
	 * Reads a typed PDF value without interpreting executable document code.
	 *
	 * @since 1.0.0
	 * @param string $source Lexical source.
	 * @param int    $cursor Offset updated in place.
	 * @param int    $depth Optional. Current nesting depth.
	 * @param bool   $references Optional. Whether indirect references are allowed.
	 * @return array Typed internal value.
	 * @throws RuntimeException For malformed or excessive syntax.
	 */
	private function vwv_value( $source, &$cursor, $depth = 0, $references = true ) {
		$this->vwv_budget();
		$this->vwv_space( $source, $cursor );
		$source_length = strlen( $source );
		if ( $depth > 32 ) {
			throw new RuntimeException( 'limit' );
		}
		if ( $cursor >= $source_length ) {
			throw new RuntimeException( 'malformed' );
		}
		$char = $source[ $cursor ];
		if ( '<<' === substr( $source, $cursor, 2 ) ) {
			$cursor += 2;
			$values  = array();
			while ( true ) {
				$this->vwv_space( $source, $cursor );
				if ( '>>' === substr( $source, $cursor, 2 ) ) {
					$cursor += 2;
					return array(
						't' => 'dict',
						'v' => $values,
					);
				}
				$key = $this->vwv_value( $source, $cursor, $depth + 1, false );
				if ( 'name' !== $key['t'] || array_key_exists( $key['v'], $values ) || count( $values ) >= 4096 ) {
					throw new RuntimeException( 'malformed' );
				}
				$values[ $key['v'] ] = $this->vwv_value( $source, $cursor, $depth + 1, $references );
			}
		}
		if ( '[' === $char ) {
			++$cursor;
			$values = array();
			while ( true ) {
				$this->vwv_space( $source, $cursor );
				if ( ']' === substr( $source, $cursor, 1 ) ) {
					++$cursor;
					return array(
						't' => 'array',
						'v' => $values,
					);
				}
				if ( count( $values ) >= 10000 ) {
					throw new RuntimeException( 'limit' );
				}
				$values[] = $this->vwv_value( $source, $cursor, $depth + 1, $references );
			}
		}
		if ( '(' === $char ) {
			++$cursor;
			$text  = '';
			$level = 1;
			while ( $cursor < $source_length && $level ) {
				if ( 0 === ( $cursor & 4095 ) ) {
					$this->vwv_budget();
				}
				$char = $source[ $cursor++ ];
				if ( '\\' === $char ) {
					if ( $cursor >= strlen( $source ) ) {
						throw new RuntimeException( 'malformed' );
					}
					$char = $source[ $cursor++ ];
					if ( preg_match( '/[0-7]/', $char ) ) {
						$octal = $char;
						for ( $i = 0; $i < 2 && $cursor < $source_length; ++$i ) {
							if ( ! preg_match( '/[0-7]/', $source[ $cursor ] ) ) {
								break;
							}
							$octal .= $source[ $cursor++ ];
						}
						$text .= chr( octdec( $octal ) & 255 );
					} elseif ( "\r" === $char || "\n" === $char ) {
						if ( "\r" === $char && "\n" === substr( $source, $cursor, 1 ) ) {
							++$cursor;
						}
					} else {
						$escapes = array(
							'n' => "\n",
							'r' => "\r",
							't' => "\t",
							'b' => "\x08",
							'f' => "\f",
						);
						$text   .= $escapes[ $char ] ?? $char;
					}
				} elseif ( '(' === $char ) {
					++$level;
					$text .= $char;
				} elseif ( ')' === $char ) {
					--$level;
					if ( $level ) {
						$text .= $char;
					}
				} else {
					if ( "\r" === $char ) {
						if ( "\n" === substr( $source, $cursor, 1 ) ) {
							++$cursor;
						}
						$char = "\n";
					}
					$text .= $char;
				}
				if ( $level > 32 || strlen( $text ) > 4194304 ) {
					throw new RuntimeException( 'limit' );
				}
			}
			if ( $level ) {
				throw new RuntimeException( 'malformed' );
			}
			return array(
				't' => 'string',
				'v' => $text,
			);
		}
		if ( '<' === $char ) {
			$end = strpos( $source, '>', $cursor + 1 );
			if ( false === $end || $end - $cursor > 8388608 ) {
				throw new RuntimeException( 'malformed' );
			}
			$hex = preg_replace( '/[\x00\x09\x0a\x0c\x0d\x20]/', '', substr( $source, $cursor + 1, $end - $cursor - 1 ) );
			if ( ! preg_match( '/^[0-9A-Fa-f]*$/D', $hex ) ) {
				throw new RuntimeException( 'malformed' );
			}
			$cursor = $end + 1;
			return array(
				't' => 'string',
				'v' => hex2bin( $hex . ( strlen( $hex ) % 2 ? '0' : '' ) ),
			);
		}
		if ( '/' === $char ) {
			++$cursor;
			$length  = strcspn( $source, "\0\t\n\f\r ()<>[]{}/%", $cursor );
			$name    = substr( $source, $cursor, $length );
			$cursor += $length;
			if ( strlen( $name ) > 512 || preg_match( '/#(?![0-9a-fA-F]{2})/', $name ) ) {
				throw new RuntimeException( 'malformed' );
			}
			$name = preg_replace_callback( '/#([0-9a-fA-F]{2})/', array( $this, 'vwv_name_escape' ), $name );
			return array(
				't' => 'name',
				'v' => $name,
			);
		}
		if ( preg_match( '/\G[+-]?(?:\d+\.?\d*|\.\d+)(?=[\x00\x09\x0a\x0c\x0d\x20()<>\[\]{}\/%]|$)/', $source, $match, 0, $cursor ) ) {
			$cursor += strlen( $match[0] );
			$number  = false === strpos( $match[0], '.' ) ? (int) $match[0] : (float) $match[0];
			if ( ! is_finite( (float) $number ) || strlen( $match[0] ) > 16 ) {
				throw new RuntimeException( 'malformed' );
			}
			if ( $references && is_int( $number ) && $number > 0 && preg_match( '/\G[\x00\x09\x0a\x0c\x0d\x20]+(\d{1,5})[\x00\x09\x0a\x0c\x0d\x20]+R\b/', $source, $ref, 0, $cursor ) ) {
				$cursor += strlen( $ref[0] );
				return array(
					't' => 'ref',
					'v' => $number,
					'g' => (int) $ref[1],
				);
			}
			return array(
				't' => 'number',
				'v' => $number,
			);
		}
		$length = strcspn( $source, "\0\t\n\f\r ()<>[]{}/%", $cursor );
		if ( ! $length || $length > 128 ) {
			throw new RuntimeException( 'malformed' );
		}
		$word    = substr( $source, $cursor, $length );
		$cursor += $length;
		return array(
			't' => 'word',
			'v' => $word,
		);
	}

	/**
	 * Decodes one name escape.
	 *
	 * @since 1.0.0
	 * @param array $matched Hexadecimal escape match.
	 * @return string One byte.
	 */
	private function vwv_name_escape( $matched ) {
		return chr( hexdec( $matched[1] ) );
	}

	/**
	 * Resolves an indirect value with cycle detection.
	 *
	 * @since 1.0.0
	 * @param array $value Internal value.
	 * @return array Resolved value.
	 * @throws RuntimeException On invalid or cyclic references.
	 */
	private function vwv_resolve( $value ) {
		return 'ref' === $value['t'] ? $this->vwv_object( $value['v'], $value['g'] ) : $value;
	}

	/**
	 * Requires a resolved dictionary.
	 *
	 * @since 1.0.0
	 * @param array $value Internal value.
	 * @return array Dictionary members.
	 * @throws RuntimeException On another value type.
	 */
	private function vwv_dictionary( $value ) {
		$value = $this->vwv_resolve( $value );
		if ( ! in_array( $value['t'], array( 'dict', 'stream' ), true ) ) {
			throw new RuntimeException( 'malformed' );
		}
		return $value['v'];
	}

	/**
	 * Reads an optional typed dictionary name without treating strings as names.
	 *
	 * @since 1.0.0
	 * @param array  $dictionary Dictionary members.
	 * @param string $key Member key.
	 * @return string Name or an empty absent value.
	 * @throws RuntimeException For an incorrect value type.
	 */
	private function vwv_named( $dictionary, $key ) {
		if ( ! isset( $dictionary[ $key ] ) ) {
			return '';
		}
		$value = $this->vwv_resolve( $dictionary[ $key ] );
		if ( 'name' !== $value['t'] ) {
			throw new RuntimeException( 'malformed' );
		}
		return $value['v'];
	}

	/**
	 * Requires a bounded nonnegative integer.
	 *
	 * @since 1.0.0
	 * @param array $value Internal number or reference.
	 * @param int   $maximum Maximum permitted value.
	 * @return int Valid integer.
	 * @throws RuntimeException On invalid numbers.
	 */
	private function vwv_integer( $value, $maximum = 16777216 ) {
		$value = $this->vwv_resolve( $value );
		if ( 'number' !== $value['t'] || ! is_int( $value['v'] ) || $value['v'] < 0 ) {
			throw new RuntimeException( 'malformed' );
		}
		if ( $value['v'] > $maximum ) {
			throw new RuntimeException( 'limit' );
		}
		return $value['v'];
	}

	/**
	 * Reads one exact indirect object at an authoritative offset.
	 *
	 * @since 1.0.0
	 * @param int  $offset Byte offset.
	 * @param bool $bootstrap Optional. Require direct stream length before xref exists.
	 * @return array Object identity and parsed value.
	 * @throws RuntimeException For incomplete objects.
	 */
	private function vwv_raw_object( $offset, $bootstrap = false ) {
		if ( $offset < 8 || ! preg_match( '/\G(\d{1,5})\s+(\d{1,5})\s+obj\b/', $this->vwv_bytes, $head, 0, $offset ) ) {
			throw new RuntimeException( 'malformed' );
		}
		if ( ! (int) $head[1] || (int) $head[2] > 65535 ) {
			throw new RuntimeException( 'malformed' );
		}
		$cursor = $offset + strlen( $head[0] );
		$value  = $this->vwv_value( $this->vwv_bytes, $cursor );
		$this->vwv_space( $this->vwv_bytes, $cursor );
		if ( 'dict' === $value['t'] && 'stream' === substr( $this->vwv_bytes, $cursor, 6 ) ) {
			$cursor += 6;
			if ( "\r\n" === substr( $this->vwv_bytes, $cursor, 2 ) ) {
				$cursor += 2;
			} elseif ( "\n" === substr( $this->vwv_bytes, $cursor, 1 ) ) {
				++$cursor;
			} else {
				throw new RuntimeException( 'malformed' );
			}
			if ( ! isset( $value['v']['Length'] ) || ( $bootstrap && 'ref' === $value['v']['Length']['t'] ) ) {
				throw new RuntimeException( 'unsupported' );
			}
			$length = $this->vwv_integer( $value['v']['Length'] );
			if ( $cursor + $length > strlen( $this->vwv_bytes ) ) {
				throw new RuntimeException( 'malformed' );
			}
			$value['t']      = 'stream';
			$value['offset'] = $cursor;
			$value['length'] = $length;
			$cursor         += $length;
			if ( ! preg_match( '/\G(?:\r\n|\r|\n)?endstream\b/', $this->vwv_bytes, $end, 0, $cursor ) ) {
				throw new RuntimeException( 'malformed' );
			}
			$cursor += strlen( $end[0] );
			$this->vwv_space( $this->vwv_bytes, $cursor );
		}
		if ( ! preg_match( '/\Gendobj(?=[\x00\x09\x0a\x0c\x0d\x20()<>\[\]{}\/%]|$)/', $this->vwv_bytes, $ending, 0, $cursor ) ) {
			throw new RuntimeException( 'malformed' );
		}
		return array(
			'id'         => (int) $head[1],
			'generation' => (int) $head[2],
			'value'      => $value,
		);
	}

	/**
	 * Resolves an object from a classic or compressed cross-reference entry.
	 *
	 * @since 1.0.0
	 * @param int $id Object number.
	 * @param int $generation Object generation.
	 * @return array Parsed value.
	 * @throws RuntimeException For missing, cyclic or mismatched objects.
	 */
	private function vwv_object( $id, $generation ) {
		$this->vwv_budget();
		if ( isset( $this->vwv_objects[ $id ] ) ) {
			if ( ( $this->vwv_xref[ $id ]['generation'] ?? 0 ) !== $generation ) {
				throw new RuntimeException( 'malformed' );
			}
			return $this->vwv_objects[ $id ];
		}
		if ( count( $this->vwv_loading ) >= 32 ) {
			throw new RuntimeException( 'limit' );
		}
		if ( isset( $this->vwv_loading[ $id ] ) || ! isset( $this->vwv_xref[ $id ] ) ) {
			throw new RuntimeException( 'malformed' );
		}
		$entry                    = $this->vwv_xref[ $id ];
		$this->vwv_loading[ $id ] = true;
		if ( 1 === $entry['kind'] && $entry['generation'] === $generation ) {
			$object = $this->vwv_raw_object( $entry['offset'] );
			if ( $object['id'] !== $id || $object['generation'] !== $generation ) {
				throw new RuntimeException( 'malformed' );
			}
			$value = $object['value'];
		} elseif ( 2 === $entry['kind'] && 0 === $generation ) {
			$value = $this->vwv_compressed_object( $id, $entry );
		} else {
			throw new RuntimeException( 'malformed' );
		}
		$this->vwv_objects[ $id ] = $value;
		unset( $this->vwv_loading[ $id ] );
		return $value;
	}

	/**
	 * Reads low-order DEFLATE bits without passing the checksum boundary.
	 *
	 * @since 1.0.0
	 * @param array $state Bit-reader state updated in place.
	 * @param int   $count Number of bits, zero through sixteen.
	 * @return int Unsigned field value.
	 * @throws RuntimeException For truncated compressed input.
	 */
	private function vwv_bits( &$state, $count ) {
		while ( $state['bits'] < $count ) {
			if ( $state['cursor'] >= $state['end'] ) {
				throw new RuntimeException( 'compression' );
			}
			$state['buffer'] |= ord( $state['data'][ $state['cursor']++ ] ) << $state['bits'];
			$state['bits']   += 8;
		}
		$value             = $state['buffer'] & ( ( 1 << $count ) - 1 );
		$state['buffer'] >>= $count;
		$state['bits']    -= $count;
		return $value;
	}

	/**
	 * Builds a canonical Huffman table with oversubscription/incompleteness checks.
	 *
	 * @since 1.0.0
	 * @param array $lengths Symbol-indexed bit lengths.
	 * @param bool  $single Optional. Permit the valid one-symbol one-bit case.
	 * @param bool  $allow_empty Optional. Permit an unused empty distance alphabet.
	 * @return array Canonical codes keyed by length and numeric code.
	 * @throws RuntimeException For malformed Huffman trees.
	 */
	private function vwv_huffman( $lengths, $single = true, $allow_empty = false ) {
		$counts = array_fill( 0, 16, 0 );
		$used   = 0;
		foreach ( $lengths as $length ) {
			if ( ! is_int( $length ) || $length < 0 || $length > 15 ) {
				throw new RuntimeException( 'compression' );
			}
			if ( $length ) {
				++$counts[ $length ];
				++$used;
			}
		}
		if ( ! $used ) {
			if ( $allow_empty ) {
				return array();
			}
			throw new RuntimeException( 'compression' );
		}
		$left = 1;
		for ( $bits = 1; $bits <= 15; ++$bits ) {
			$left = ( $left << 1 ) - $counts[ $bits ];
			if ( $left < 0 ) {
				throw new RuntimeException( 'compression' );
			}
		}
		if ( $left && ! ( $single && 1 === $used && 1 === $counts[1] ) ) {
			throw new RuntimeException( 'compression' );
		}
		$code = 0;
		$next = array();
		for ( $bits = 1; $bits <= 15; ++$bits ) {
			$code          = ( $code + $counts[ $bits - 1 ] ) << 1;
			$next[ $bits ] = $code;
		}
		$table = array();
		foreach ( $lengths as $symbol => $bits ) {
			if ( $bits ) {
				$table[ $bits ][ $next[ $bits ]++ ] = $symbol;
			}
		}
		return $table;
	}

	/**
	 * Reads one canonical Huffman symbol in transmitted code-bit order.
	 *
	 * @since 1.0.0
	 * @param array $state Bit reader updated in place.
	 * @param array $table Validated canonical table.
	 * @return int Decoded symbol.
	 * @throws RuntimeException For an absent/invalid code.
	 */
	private function vwv_symbol( &$state, $table ) {
		$code = 0;
		for ( $bits = 1; $bits <= 15; ++$bits ) {
			$code = ( $code << 1 ) | $this->vwv_bits( $state, 1 );
			if ( isset( $table[ $bits ][ $code ] ) ) {
				return $table[ $bits ][ $code ];
			}
		}
		throw new RuntimeException( 'compression' );
	}

	/**
	 * Reads a bounded dynamic literal/distance alphabet.
	 *
	 * @since 1.0.0
	 * @param array $state Bit reader updated in place.
	 * @return array Literal/length and distance Huffman tables.
	 * @throws RuntimeException For malformed repeat counts or missing end code.
	 */
	private function vwv_dynamic( &$state ) {
		$literals  = $this->vwv_bits( $state, 5 ) + 257;
		$distances = $this->vwv_bits( $state, 5 ) + 1;
		$count     = $this->vwv_bits( $state, 4 ) + 4;
		if ( $literals > 286 ) {
			throw new RuntimeException( 'compression' );
		}
		$order   = array( 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 );
		$lengths = array_fill( 0, 19, 0 );
		for ( $i = 0; $i < $count; ++$i ) {
			$lengths[ $order[ $i ] ] = $this->vwv_bits( $state, 3 );
		}
		$table    = $this->vwv_huffman( $lengths, false );
		$lengths  = array();
		$total    = $literals + $distances;
		$position = 0;
		while ( $position < $total ) {
			$this->vwv_budget();
			$symbol = $this->vwv_symbol( $state, $table );
			if ( $symbol <= 15 ) {
				$lengths[] = $symbol;
				++$position;
				continue;
			}
			if ( 16 === $symbol && ! $position ) {
				throw new RuntimeException( 'compression' );
			}
			$repeat = 16 === $symbol ? $this->vwv_bits( $state, 2 ) + 3 : ( 17 === $symbol ? $this->vwv_bits( $state, 3 ) + 3 : $this->vwv_bits( $state, 7 ) + 11 );
			$value  = 16 === $symbol ? $lengths[ $position - 1 ] : 0;
			if ( $position + $repeat > $total ) {
				throw new RuntimeException( 'compression' );
			}
			for ( $i = 0; $i < $repeat; ++$i ) {
				$lengths[] = $value;
			}
			$position += $repeat;
		}
		if ( ! $lengths[256] ) {
			throw new RuntimeException( 'compression' );
		}
		return array( $this->vwv_huffman( array_slice( $lengths, 0, $literals ) ), $this->vwv_huffman( array_slice( $lengths, $literals ), true, true ) );
	}

	/**
	 * Decodes the bounded RFC1950/1951 subset without a warning-producing API.
	 *
	 * Stored, fixed and dynamic blocks are supported. Preset dictionaries are
	 * rejected. Output capacity is checked before every literal/copy/allocation.
	 *
	 * @since 1.0.0
	 * @param string $data Encoded bytes.
	 * @return string Decoded bytes.
	 * @throws RuntimeException For invalid or oversized compressed input.
	 */
	private function vwv_inflate( $data ) {
		if ( strlen( $data ) < 6 || 8 !== ( ord( $data[0] ) & 15 ) || ( ord( $data[0] ) >> 4 ) > 7 || ( ( ord( $data[0] ) << 8 ) + ord( $data[1] ) ) % 31 || ( ord( $data[1] ) & 32 ) ) {
			throw new RuntimeException( 'compression' );
		}
		$state         = array(
			'data'   => $data,
			'cursor' => 2,
			'end'    => strlen( $data ) - 4,
			'buffer' => 0,
			'bits'   => 0,
		);
		$window        = 1 << ( ( ord( $data[0] ) >> 4 ) + 8 );
		$output        = '';
		$length        = 0;
		$work          = 0;
		$length_base   = array( 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 );
		$length_bits   = array( 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 );
		$distance_base = array( 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 );
		$distance_bits = array( 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 );
		do {
			$this->vwv_budget();
			$final = $this->vwv_bits( $state, 1 );
			$type  = $this->vwv_bits( $state, 2 );
			if ( 0 === $type ) {
				$state['bits']   = 0;
				$state['buffer'] = 0;
				$count           = $this->vwv_bits( $state, 16 );
				$inverse         = $this->vwv_bits( $state, 16 );
				if ( 65535 !== ( $count ^ $inverse ) || $state['cursor'] + $count > $state['end'] || $length + $count > 4194304 || $this->vwv_decoded + $length + $count > 16777216 ) {
					throw new RuntimeException( 'compression' );
				}
				$output          .= substr( $data, $state['cursor'], $count );
				$length          += $count;
				$state['cursor'] += $count;
				continue;
			}
			if ( 3 === $type ) {
				throw new RuntimeException( 'compression' );
			}
			if ( 1 === $type ) {
				$lengths = array_merge( array_fill( 0, 144, 8 ), array_fill( 0, 112, 9 ), array_fill( 0, 24, 7 ), array_fill( 0, 8, 8 ) );
				$tables  = array( $this->vwv_huffman( $lengths ), $this->vwv_huffman( array_fill( 0, 32, 5 ) ) );
			} else {
				$tables = $this->vwv_dynamic( $state );
			}
			while ( true ) {
				++$work;
				if ( $work > 4194304 ) {
					throw new RuntimeException( 'limit' );
				}
				if ( 0 === ( $work & 1023 ) ) {
					$this->vwv_budget();
				}
				$symbol = $this->vwv_symbol( $state, $tables[0] );
				if ( 256 === $symbol ) {
					break;
				}
				if ( $symbol < 256 ) {
					if ( $length >= 4194304 || $this->vwv_decoded + $length >= 16777216 ) {
						throw new RuntimeException( 'compression' );
					}
					$output .= chr( $symbol );
					++$length;
					continue;
				}
				if ( $symbol > 285 ) {
					throw new RuntimeException( 'compression' );
				}
				$index         = $symbol - 257;
				$count         = $length_base[ $index ] + $this->vwv_bits( $state, $length_bits[ $index ] );
				$distance_code = $this->vwv_symbol( $state, $tables[1] );
				if ( $distance_code > 29 ) {
					throw new RuntimeException( 'compression' );
				}
				$distance = $distance_base[ $distance_code ] + $this->vwv_bits( $state, $distance_bits[ $distance_code ] );
				if ( $distance > $length || $distance > $window || $length + $count > 4194304 || $this->vwv_decoded + $length + $count > 16777216 ) {
					throw new RuntimeException( 'compression' );
				}
				$chunk = substr( $output, $length - $distance, min( $distance, $count ) );
				if ( $count > $distance ) {
					$chunk = substr( str_repeat( $chunk, (int) ceil( $count / $distance ) ), 0, $count );
				}
				$output .= $chunk;
				$length += $count;
			}
		} while ( ! $final );
		if ( $state['cursor'] !== $state['end'] || ! hash_equals( substr( $data, -4 ), hex2bin( hash( 'adler32', $output ) ) ) ) {
			throw new RuntimeException( 'compression' );
		}
		return $output;
	}

	/**
	 * Decodes one cached stream using explicit filter and allocation budgets.
	 *
	 * @since 1.0.0
	 * @param array $stream Resolved stream object.
	 * @return string Decoded stream.
	 * @throws RuntimeException For unsupported filters or exhausted budgets.
	 */
	private function vwv_stream( $stream ) {
		if ( 'stream' !== $stream['t'] ) {
			throw new RuntimeException( 'malformed' );
		}
		$key = $stream['offset'];
		if ( isset( $this->vwv_streams[ $key ] ) ) {
			return $this->vwv_streams[ $key ];
		}
		$dict = $stream['v'];
		$data = substr( $this->vwv_bytes, $stream['offset'], $stream['length'] );
		if ( isset( $dict['Filter'] ) ) {
			$filter = $this->vwv_resolve( $dict['Filter'] );
			if ( 'array' === $filter['t'] && 1 === count( $filter['v'] ) ) {
				$filter = $this->vwv_resolve( $filter['v'][0] );
			}
			if ( 'name' !== $filter['t'] || 'FlateDecode' !== $filter['v'] ) {
				throw new RuntimeException( 'unsupported' );
			}
			$data = $this->vwv_inflate( $data );
			if ( isset( $dict['DecodeParms'] ) ) {
				$params = $this->vwv_resolve( $dict['DecodeParms'] );
				if ( 'array' === $params['t'] && 1 === count( $params['v'] ) ) {
					$params = $this->vwv_resolve( $params['v'][0] );
				}
				if ( ! ( 'word' === $params['t'] && 'null' === $params['v'] ) ) {
					$params    = $this->vwv_dictionary( $params );
					$predictor = isset( $params['Predictor'] ) ? $this->vwv_integer( $params['Predictor'], 15 ) : 1;
					if ( 1 !== $predictor ) {
						$columns = isset( $params['Columns'] ) ? $this->vwv_integer( $params['Columns'], 4096 ) : 1;
						$colors  = isset( $params['Colors'] ) ? $this->vwv_integer( $params['Colors'], 4 ) : 1;
						$bits    = isset( $params['BitsPerComponent'] ) ? $this->vwv_integer( $params['BitsPerComponent'], 16 ) : 8;
						if ( $predictor < 10 || 1 !== $colors || 8 !== $bits || ! $columns ) {
							throw new RuntimeException( 'unsupported' );
						}
						$data = $this->vwv_predictor( $data, $columns );
					}
				}
			}
		} elseif ( isset( $dict['DecodeParms'] ) ) {
			throw new RuntimeException( 'malformed' );
		}
		$this->vwv_decoded += strlen( $data );
		if ( strlen( $data ) > 4194304 || $this->vwv_decoded > 16777216 ) {
			throw new RuntimeException( 'limit' );
		}
		$this->vwv_streams[ $key ] = $data;
		return $data;
	}

	/**
	 * Reconstructs bounded 8-bit grayscale PNG predictor rows used by xref data.
	 *
	 * @since 1.0.0
	 * @param string $data Predictor-encoded bytes including each row type.
	 * @param int    $columns Bytes per decoded row.
	 * @return string Reconstructed rows.
	 * @throws RuntimeException For malformed rows.
	 */
	private function vwv_predictor( $data, $columns ) {
		$data_length = strlen( $data );
		if ( $data_length % ( $columns + 1 ) ) {
			throw new RuntimeException( 'malformed' );
		}
		$output   = '';
		$previous = str_repeat( "\0", $columns );
		for ( $cursor = 0; $cursor < $data_length; $cursor += $columns + 1 ) {
			$this->vwv_budget();
			$type = ord( $data[ $cursor ] );
			if ( $type > 4 ) {
				throw new RuntimeException( 'malformed' );
			}
			$row = '';
			for ( $column = 0; $column < $columns; ++$column ) {
				$left = $column ? ord( $row[ $column - 1 ] ) : 0;
				$up   = ord( $previous[ $column ] );
				$diag = $column ? ord( $previous[ $column - 1 ] ) : 0;
				$add  = 0;
				if ( 1 === $type ) {
					$add = $left;
				} elseif ( 2 === $type ) {
					$add = $up;
				} elseif ( 3 === $type ) {
					$add = intdiv( $left + $up, 2 );
				} elseif ( 4 === $type ) {
					$estimate = $left + $up - $diag;
					$a        = abs( $estimate - $left );
					$b        = abs( $estimate - $up );
					$c        = abs( $estimate - $diag );
					$add      = $a <= $b && $a <= $c ? $left : ( $b <= $c ? $up : $diag );
				}
				$row .= chr( ( ord( $data[ $cursor + $column + 1 ] ) + $add ) & 255 );
			}
			$output  .= $row;
			$previous = $row;
		}
		return $output;
	}

	/**
	 * Loads the sole classic or stream cross-reference section.
	 *
	 * @since 1.0.0
	 * @return array Trailer dictionary.
	 * @throws RuntimeException For invalid, incremental or hybrid sections.
	 */
	private function vwv_cross_reference() {
		if ( ! preg_match( '/startxref\s+(\d{1,10})\s+%%EOF[\x00\x09\x0a\x0c\x0d\x20]*$/D', substr( $this->vwv_bytes, -1024 ), $tail ) ) {
			throw new RuntimeException( 'malformed' );
		}
		$cursor      = (int) $tail[1];
		$xref_offset = $cursor;
		$xref_object = null;
		$seen        = array();
		if ( 'xref' === substr( $this->vwv_bytes, $cursor, 4 ) ) {
			$cursor += 4;
			while ( true ) {
				$this->vwv_space( $this->vwv_bytes, $cursor );
				if ( 'trailer' === substr( $this->vwv_bytes, $cursor, 7 ) ) {
					$cursor += 7;
					$trailer = $this->vwv_dictionary( $this->vwv_value( $this->vwv_bytes, $cursor ) );
					break;
				}
				if ( ! preg_match( '/\G(\d{1,5})\s+(\d{1,5})[\x20\x09]*(?:\r\n|\r|\n)/', $this->vwv_bytes, $section, 0, $cursor ) ) {
					throw new RuntimeException( 'malformed' );
				}
				$cursor += strlen( $section[0] );
				$first   = (int) $section[1];
				$count   = (int) $section[2];
				if ( ! $count || $first + $count > 10000 ) {
					throw new RuntimeException( 'limit' );
				}
				for ( $id = $first; $id < $first + $count; ++$id ) {
					$this->vwv_budget();
					if ( isset( $seen[ $id ] ) || ! preg_match( '/\G(\d{10}) (\d{5}) ([nf])(?:[\x20\x09]*(?:\r\n|\r|\n))/', $this->vwv_bytes, $entry, 0, $cursor ) ) {
						throw new RuntimeException( 'malformed' );
					}
					$seen[ $id ] = true;
					$cursor     += strlen( $entry[0] );
					if ( 'n' === $entry[3] ) {
						$this->vwv_xref[ $id ] = array(
							'kind'       => 1,
							'offset'     => (int) $entry[1],
							'generation' => (int) $entry[2],
						);
					}
				}
			}
		} else {
			$object      = $this->vwv_raw_object( $cursor, true );
			$xref_object = $object;
			$stream      = $object['value'];
			$trailer     = $this->vwv_dictionary( $stream );
			if ( 'XRef' !== $this->vwv_named( $trailer, 'Type' ) || 'stream' !== $stream['t'] || ! isset( $trailer['W'], $trailer['Size'] ) ) {
				throw new RuntimeException( 'malformed' );
			}
			$widths = $trailer['W'];
			if ( 'array' !== $widths['t'] || 3 !== count( $widths['v'] ) ) {
				throw new RuntimeException( 'malformed' );
			}
			$widths = array_map( array( $this, 'vwv_xref_width' ), $widths['v'] );
			$width  = array_sum( $widths );
			$size   = $this->vwv_integer( $trailer['Size'], 10000 );
			$index  = $trailer['Index'] ?? array(
				't' => 'array',
				'v' => array(
					array(
						't' => 'number',
						'v' => 0,
					),
					array(
						't' => 'number',
						'v' => $size,
					),
				),
			);
			if ( ! $width || 'array' !== $index['t'] || count( $index['v'] ) % 2 ) {
				throw new RuntimeException( 'malformed' );
			}
			$data        = $this->vwv_stream( $stream );
			$cursor      = 0;
			$index_count = count( $index['v'] );
			for ( $i = 0; $i < $index_count; $i += 2 ) {
				$first = $this->vwv_integer( $index['v'][ $i ], 10000 );
				$count = $this->vwv_integer( $index['v'][ $i + 1 ], 10000 );
				if ( ! $count || $first + $count > $size || $cursor + $count * $width > strlen( $data ) ) {
					throw new RuntimeException( 'malformed' );
				}
				for ( $id = $first; $id < $first + $count; ++$id ) {
					$this->vwv_budget();
					if ( isset( $seen[ $id ] ) ) {
						throw new RuntimeException( 'malformed' );
					}
					$seen[ $id ] = true;
					$fields      = array();
					foreach ( $widths as $field => $bytes ) {
						$value = 0 === $field && ! $bytes ? 1 : 0;
						for ( $byte = 0; $byte < $bytes; ++$byte ) {
							$value = ( $value << 8 ) | ord( $data[ $cursor++ ] );
						}
						$fields[] = $value;
					}
					if ( 1 === $fields[0] ) {
						$this->vwv_xref[ $id ] = array(
							'kind'       => 1,
							'offset'     => $fields[1],
							'generation' => $fields[2],
						);
					} elseif ( 2 === $fields[0] ) {
						$this->vwv_xref[ $id ] = array(
							'kind'       => 2,
							'stream'     => $fields[1],
							'index'      => $fields[2],
							'generation' => 0,
						);
					} elseif ( 0 !== $fields[0] ) {
						throw new RuntimeException( 'unsupported' );
					}
				}
			}
			if ( strlen( $data ) !== $cursor ) {
				throw new RuntimeException( 'malformed' );
			}
		}
		if ( isset( $trailer['Encrypt'] ) ) {
			throw new RuntimeException( 'encrypted' );
		}
		if ( isset( $trailer['Prev'] ) || isset( $trailer['XRefStm'] ) ) {
			throw new RuntimeException( 'unsupported' );
		}
		if ( ! isset( $trailer['Size'], $trailer['Root'] ) || count( $seen ) !== $this->vwv_integer( $trailer['Size'], 10000 ) || ! isset( $seen[0] ) || isset( $this->vwv_xref[0] ) || max( array_keys( $seen ) ) !== count( $seen ) - 1 || 'ref' !== $trailer['Root']['t'] ) {
			throw new RuntimeException( 'malformed' );
		}
		if ( null !== $xref_object ) {
			$own            = $this->vwv_xref[ $xref_object['id'] ] ?? array();
			$own_offset     = $own['offset'] ?? -1;
			$own_generation = $own['generation'] ?? -1;
			if ( 1 !== ( $own['kind'] ?? 0 ) || $xref_offset !== $own_offset || $xref_object['generation'] !== $own_generation ) {
				throw new RuntimeException( 'malformed' );
			}
		}
		return $trailer;
	}

	/**
	 * Requires a direct cross-reference field width.
	 *
	 * @since 1.0.0
	 * @param array $value Direct number.
	 * @return int Width from zero to four bytes.
	 * @throws RuntimeException For unsupported widths.
	 */
	private function vwv_xref_width( $value ) {
		if ( 'number' !== $value['t'] || ! is_int( $value['v'] ) || $value['v'] < 0 || $value['v'] > 4 ) {
			throw new RuntimeException( 'unsupported' );
		}
		return $value['v'];
	}

	/**
	 * Resolves a compressed object by its validated object-stream index.
	 *
	 * @since 1.0.0
	 * @param int   $id Requested object number.
	 * @param array $entry Compressed cross-reference entry.
	 * @return array Parsed object value.
	 * @throws RuntimeException For malformed object streams.
	 */
	private function vwv_compressed_object( $id, $entry ) {
		$stream = $this->vwv_object( $entry['stream'], 0 );
		$dict   = $this->vwv_dictionary( $stream );
		if ( 'stream' !== $stream['t'] || 'ObjStm' !== $this->vwv_named( $dict, 'Type' ) || ! isset( $dict['N'], $dict['First'] ) || isset( $dict['Extends'] ) ) {
			throw new RuntimeException( 'unsupported' );
		}
		$count = $this->vwv_integer( $dict['N'], 1000 );
		$first = $this->vwv_integer( $dict['First'], 4194304 );
		$data  = $this->vwv_stream( $stream );
		if ( ! $count || $entry['index'] >= $count || $first >= strlen( $data ) ) {
			throw new RuntimeException( 'malformed' );
		}
		$header  = substr( $data, 0, $first );
		$cursor  = 0;
		$ids     = array();
		$offsets = array();
		for ( $index = 0; $index < $count; ++$index ) {
			$number = $this->vwv_integer( $this->vwv_value( $header, $cursor, 0, false ), 9999 );
			$offset = $this->vwv_integer( $this->vwv_value( $header, $cursor, 0, false ), 4194304 );
			if ( ! $number || in_array( $number, $ids, true ) || ( $index && $offset <= $offsets[ $index - 1 ] ) ) {
				throw new RuntimeException( 'malformed' );
			}
			$ids[]     = $number;
			$offsets[] = $offset;
		}
		$this->vwv_space( $header, $cursor );
		if ( strlen( $header ) !== $cursor || $ids[ $entry['index'] ] !== $id ) {
			throw new RuntimeException( 'malformed' );
		}
		$start = $first + $offsets[ $entry['index'] ];
		$end   = isset( $offsets[ $entry['index'] + 1 ] ) ? $first + $offsets[ $entry['index'] + 1 ] : strlen( $data );
		if ( $start >= $end || $end > strlen( $data ) ) {
			throw new RuntimeException( 'malformed' );
		}
		$part   = substr( $data, $start, $end - $start );
		$cursor = 0;
		$value  = $this->vwv_value( $part, $cursor );
		$this->vwv_space( $part, $cursor );
		if ( strlen( $part ) !== $cursor || 'ref' === $value['t'] ) {
			throw new RuntimeException( 'malformed' );
		}
		return $value;
	}

	/**
	 * Traverses the authoritative page tree and extracts page content in order.
	 *
	 * @since 1.0.0
	 * @return array Format and one-based pages.
	 * @throws RuntimeException For invalid structures or absent readable text.
	 */
	private function vwv_document() {
		$trailer = $this->vwv_cross_reference();
		$root    = $this->vwv_dictionary( $trailer['Root'] );
		if ( 'Catalog' !== $this->vwv_named( $root, 'Type' ) || ! isset( $root['Pages'] ) ) {
			throw new RuntimeException( 'malformed' );
		}
		$this->vwv_builtin_type1 = str_starts_with( $this->vwv_bytes, '%PDF-1.' ) && ( ! isset( $root['Version'] ) || ( 'name' === $root['Version']['t'] && 1 === preg_match( '/^1\.[0-7]$/D', $root['Version']['v'] ) ) );

		$seen  = array();
		$order = array();
		$this->vwv_page_tree( $root['Pages'], array(), $seen, $order, 0 );
		$pages = array();
		foreach ( $order as $page ) {
			$content = '';
			if ( isset( $page['dict']['Contents'] ) ) {
				$contents = $this->vwv_resolve( $page['dict']['Contents'] );
				$members  = 'array' === $contents['t'] ? $contents['v'] : array( $contents );
				if ( count( $members ) > 1000 ) {
					throw new RuntimeException( 'limit' );
				}
				foreach ( $members as $member ) {
					$part = $this->vwv_stream( $this->vwv_resolve( $member ) );
					if ( strlen( $content ) + strlen( $part ) + 1 > 4194304 ) {
						throw new RuntimeException( 'limit' );
					}
					$content .= $part . "\n";
				}
			}
			$text                         = $this->vwv_content( $content, $page['resources'], array(), 0 );
			$text                         = preg_replace( '/[\x00-\x08\x0b\x0c\x0e-\x1f]/u', ' ', $text );
			$pages[ count( $pages ) + 1 ] = trim( $text );
		}
		if ( ! $pages || '' === trim( implode( '', $pages ) ) ) {
			throw new RuntimeException( 'no_text' );
		}
		return array(
			'format' => 'pdf-bounded',
			'pages'  => $pages,
		);
	}

	/**
	 * Builds one ordered page list with inherited resources and cycle checks.
	 *
	 * @since 1.0.0
	 * @param array $node Page-tree reference.
	 * @param array $inherited Parent resources.
	 * @param array $seen Seen indirect object numbers, updated in place.
	 * @param array $order Ordered page descriptors, updated in place.
	 * @param int   $depth Current tree depth.
	 * @return int Number of descendant pages.
	 * @throws RuntimeException For cycles, inconsistent counts or limits.
	 */
	private function vwv_page_tree( $node, $inherited, &$seen, &$order, $depth ) {
		$this->vwv_budget();
		if ( $depth > 32 ) {
			throw new RuntimeException( 'limit' );
		}
		if ( 'ref' !== $node['t'] || isset( $seen[ $node['v'] ] ) ) {
			throw new RuntimeException( 'malformed' );
		}
		$seen[ $node['v'] ] = true;
		$dict               = $this->vwv_dictionary( $node );
		$resources          = isset( $dict['Resources'] ) ? $this->vwv_dictionary( $dict['Resources'] ) : $inherited;
		if ( 'Page' === $this->vwv_named( $dict, 'Type' ) ) {
			if ( count( $order ) >= 500 ) {
				throw new RuntimeException( 'limit' );
			}
			$order[] = array(
				'dict'      => $dict,
				'resources' => $resources,
			);
			return 1;
		}
		if ( 'Pages' !== $this->vwv_named( $dict, 'Type' ) || ! isset( $dict['Kids'], $dict['Count'] ) ) {
			throw new RuntimeException( 'malformed' );
		}
		$kids = $this->vwv_resolve( $dict['Kids'] );
		if ( 'array' !== $kids['t'] ) {
			throw new RuntimeException( 'malformed' );
		}
		if ( count( $kids['v'] ) > 500 ) {
			throw new RuntimeException( 'limit' );
		}
		$count = 0;
		foreach ( $kids['v'] as $kid ) {
			$count += $this->vwv_page_tree( $kid, $resources, $seen, $order, $depth + 1 );
		}
		if ( $count !== $this->vwv_integer( $dict['Count'], 500 ) ) {
			throw new RuntimeException( 'malformed' );
		}
		return $count;
	}

	/**
	 * Resolves one font's supported extraction encoding.
	 *
	 * @since 1.0.0
	 * @param array  $resources Current resource dictionary.
	 * @param string $name Resource font name.
	 * @return array Supported character mapping descriptor.
	 * @throws RuntimeException For unsupported fonts or mappings.
	 */
	private function vwv_font( $resources, $name ) {
		$fonts = isset( $resources['Font'] ) ? $this->vwv_dictionary( $resources['Font'] ) : array();
		if ( ! isset( $fonts[ $name ] ) ) {
			throw new RuntimeException( 'encoding' );
		}
		$key = 'ref' === $fonts[ $name ]['t'] ? $fonts[ $name ]['v'] . ':' . $fonts[ $name ]['g'] : '';
		if ( $key && isset( $this->vwv_fonts[ $key ] ) ) {
			return $this->vwv_fonts[ $key ];
		}
		$object = $this->vwv_resolve( $fonts[ $name ] );
		if ( ! in_array( $object['t'], array( 'dict', 'stream' ), true ) ) {
			throw new RuntimeException( 'malformed' );
		}
		$font = $object['v'];
		$type = $this->vwv_named( $font, 'Subtype' );
		if ( ! in_array( $type, array( 'Type1', 'TrueType', 'Type0' ), true ) ) {
			throw new RuntimeException( 'encoding' );
		}
		if ( 'Type0' === $type && 'Identity-H' !== $this->vwv_named( $font, 'Encoding' ) ) {
			throw new RuntimeException( 'encoding' );
		}
		if ( isset( $font['ToUnicode'] ) ) {
			$cmap = $this->vwv_resolve( $font['ToUnicode'] );
			if ( isset( $cmap['v']['UseCMap'] ) ) {
				throw new RuntimeException( 'encoding' );
			}
			$mapping = $this->vwv_cmap( $this->vwv_stream( $cmap ) );
			foreach ( $mapping['ranges'] as $range ) {
				if ( ( 'Type0' === $type && 2 !== strlen( $range[0] ) ) || ( 'Type0' !== $type && 1 !== strlen( $range[0] ) ) ) {
					throw new RuntimeException( 'encoding' );
				}
			}
			if ( $key ) {
				$this->vwv_fonts[ $key ] = $mapping;
			}
			return $mapping;
		}
		if ( 'Type0' === $type ) {
			throw new RuntimeException( 'encoding' );
		}
		$encoding = $this->vwv_named( $font, 'Encoding' );
		if ( 'WinAnsiEncoding' === $encoding ) {
			$mapping = array( 'winansi' => true );
		} elseif ( 'Type1' === $type && 'dict' === $object['t'] && $this->vwv_implicit_standard_font( $font ) ) {
			$mapping = array( 'standard_latin' => true );
		} else {
			throw new RuntimeException( 'encoding' );
		}
		if ( $key ) {
			$this->vwv_fonts[ $key ] = $mapping;
		}
		return $mapping;
	}

	/**
	 * Recognizes the bare Latin standard fonts of ISO 32000-1 §9.6.2.2.
	 *
	 * @since 1.0.0
	 * @param array $font Resolved PDF 1.x Type 1 font dictionary.
	 * @return bool Whether the built-in StandardEncoding is unambiguous.
	 */
	private function vwv_implicit_standard_font( array $font ): bool {
		if ( ! $this->vwv_builtin_type1 || isset( $font['Encoding'] ) || isset( $font['FontDescriptor'] ) || isset( $font['FirstChar'] ) || isset( $font['LastChar'] ) || isset( $font['Widths'] ) || 'name' !== ( $font['Type']['t'] ?? '' ) || 'Font' !== $font['Type']['v'] || 'name' !== ( $font['BaseFont']['t'] ?? '' ) ) {
			return false;
		}
		return in_array(
			$font['BaseFont']['v'],
			array(
				'Courier',
				'Courier-Bold',
				'Courier-Oblique',
				'Courier-BoldOblique',
				'Helvetica',
				'Helvetica-Bold',
				'Helvetica-Oblique',
				'Helvetica-BoldOblique',
				'Times-Roman',
				'Times-Bold',
				'Times-Italic',
				'Times-BoldItalic',
			),
			true
		);
	}

	/**
	 * Requires a nonempty valid UTF-16BE Unicode mapping destination.
	 *
	 * @since 1.0.0
	 * @param string $bytes UTF-16BE bytes, including valid surrogate pairs.
	 * @return string UTF-8 sequence without replacement/transliteration.
	 * @throws RuntimeException For invalid Unicode.
	 */
	private function vwv_unicode( $bytes ) {
		if ( '' === $bytes || strlen( $bytes ) > 256 || strlen( $bytes ) % 2 || ! mb_check_encoding( $bytes, 'UTF-16BE' ) ) {
			throw new RuntimeException( 'encoding' );
		}
		return mb_convert_encoding( $bytes, 'UTF-8', 'UTF-16BE' );
	}

	/**
	 * Increments a big-endian byte string without integer overflow.
	 *
	 * @since 1.0.0
	 * @param string $bytes Byte string.
	 * @return string Incremented string of identical length.
	 * @throws RuntimeException On overflow.
	 */
	private function vwv_increment( $bytes ) {
		for ( $i = strlen( $bytes ) - 1; $i >= 0; --$i ) {
			$value       = ord( $bytes[ $i ] );
			$bytes[ $i ] = chr( ( $value + 1 ) & 255 );
			if ( $value < 255 ) {
				return $bytes;
			}
		}
		throw new RuntimeException( 'encoding' );
	}

	/**
	 * Parses declarative ToUnicode codespaces, bfchar and bfrange sections.
	 *
	 * No PostScript/CMap instruction is executed. Inherited/CID/vertical maps
	 * outside this explicitly supported representation fail rather than guessing.
	 *
	 * @since 1.0.0
	 * @param string $data Decoded CMap source.
	 * @return array Source ranges and hexadecimal-keyed UTF-8 destinations.
	 * @throws RuntimeException For unsupported or ambiguous maps.
	 */
	private function vwv_cmap( $data ) {
		$cursor = 0;
		$tokens = array();
		while ( true ) {
			$this->vwv_space( $data, $cursor );
			if ( strlen( $data ) === $cursor ) {
				break;
			}
			$tokens[] = $this->vwv_value( $data, $cursor, 0, false );
			if ( count( $tokens ) > 20000 ) {
				throw new RuntimeException( 'limit' );
			}
		}
		$ranges      = array();
		$map         = array();
		$token_count = count( $tokens );
		for ( $i = 0; $i < $token_count; ++$i ) {
			$token = $tokens[ $i ];
			if ( 'name' === $token['t'] && 'WMode' === $token['v'] && ( 'number' !== ( $tokens[ $i + 1 ]['t'] ?? '' ) || 0 !== $tokens[ $i + 1 ]['v'] ) ) {
				throw new RuntimeException( 'encoding' );
			}
			if ( 'word' !== $token['t'] ) {
				continue;
			}
			if ( in_array( $token['v'], array( 'usecmap', 'begincidchar', 'begincidrange', 'beginnotdefchar', 'beginnotdefrange' ), true ) ) {
				throw new RuntimeException( 'encoding' );
			}
			$ends = array(
				'begincodespacerange' => 'endcodespacerange',
				'beginbfchar'         => 'endbfchar',
				'beginbfrange'        => 'endbfrange',
			);
			if ( ! isset( $ends[ $token['v'] ] ) ) {
				continue;
			}
			$count = $i ? $this->vwv_integer( $tokens[ $i - 1 ], 65536 ) : 0;
			if ( ! $count ) {
				throw new RuntimeException( 'encoding' );
			}
			for ( $entry = 0; $entry < $count; ++$entry ) {
				$this->vwv_budget();
				$from = $tokens[ ++$i ] ?? array();
				$to   = $tokens[ ++$i ] ?? array();
				if ( 'string' !== ( $from['t'] ?? '' ) || '' === $from['v'] || strlen( $from['v'] ) > 4 ) {
					throw new RuntimeException( 'encoding' );
				}
				if ( 'beginbfchar' === $token['v'] ) {
					if ( 'string' !== ( $to['t'] ?? '' ) ) {
						throw new RuntimeException( 'encoding' );
					}
					$this->vwv_mapping( $map, $from['v'], $to['v'] );
					continue;
				}
				if ( 'string' !== ( $to['t'] ?? '' ) || strlen( $from['v'] ) !== strlen( $to['v'] ) || strcmp( $from['v'], $to['v'] ) > 0 ) {
					throw new RuntimeException( 'encoding' );
				}
				if ( 'begincodespacerange' === $token['v'] ) {
					if ( count( $ranges ) >= 256 ) {
						throw new RuntimeException( 'limit' );
					}
					$ranges[] = array( $from['v'], $to['v'] );
					continue;
				}
				$destination = $tokens[ ++$i ] ?? array();
				$distance    = hexdec( bin2hex( $to['v'] ) ) - hexdec( bin2hex( $from['v'] ) );
				if ( $distance > 65535 || ! in_array( $destination['t'] ?? '', array( 'string', 'array' ), true ) ) {
					throw new RuntimeException( 'encoding' );
				}
				if ( 'array' === $destination['t'] && count( $destination['v'] ) !== $distance + 1 ) {
					throw new RuntimeException( 'encoding' );
				}
				$code = $from['v'];
				for ( $offset = 0; $offset <= $distance; ++$offset ) {
					$target = 'array' === $destination['t'] ? $destination['v'][ $offset ] : $destination;
					if ( 'string' !== $target['t'] ) {
						throw new RuntimeException( 'encoding' );
					}
					$this->vwv_mapping( $map, $code, $target['v'] );
					if ( $offset < $distance ) {
						$code = $this->vwv_increment( $code );
						if ( 'string' === $destination['t'] ) {
							$destination['v'] = $this->vwv_increment( $destination['v'] );
						}
					}
				}
			}
			$end = $tokens[ ++$i ] ?? array();
			if ( 'word' !== ( $end['t'] ?? '' ) || $ends[ $token['v'] ] !== $end['v'] ) {
				throw new RuntimeException( 'encoding' );
			}
		}
		if ( ! $ranges || ! $map ) {
			throw new RuntimeException( 'encoding' );
		}
		foreach ( $map as $code => $text ) {
			$source = hex2bin( substr( $code, 1 ) );
			if ( 1 !== $this->vwv_codespace_count( $source, $ranges ) ) {
				throw new RuntimeException( 'encoding' );
			}
		}
		return array(
			'ranges' => $ranges,
			'map'    => $map,
		);
	}

	/**
	 * Adds a unique source-to-Unicode map entry within a global budget.
	 *
	 * @since 1.0.0
	 * @param array  $map Mapping table updated in place.
	 * @param string $source Source bytes.
	 * @param string $destination UTF-16BE bytes.
	 * @throws RuntimeException For duplicate or excessive maps.
	 */
	private function vwv_mapping( &$map, $source, $destination ) {
		$this->vwv_budget();
		$key = 'x' . bin2hex( $source );
		if ( isset( $map[ $key ] ) || count( $map ) >= 65536 ) {
			throw new RuntimeException( 'encoding' );
		}
		$map[ $key ] = $this->vwv_unicode( $destination );
	}

	/**
	 * Counts matching bytewise codespace rectangles of identical code length.
	 *
	 * @since 1.0.0
	 * @param string $code Source character bytes.
	 * @param array  $ranges Explicit inclusive ranges.
	 * @return int Number of matching ranges.
	 */
	private function vwv_codespace_count( $code, $ranges ) {
		$count       = 0;
		$code_length = strlen( $code );
		foreach ( $ranges as $range ) {
			if ( strlen( $code ) !== strlen( $range[0] ) ) {
				continue;
			}
			$matches = true;
			for ( $i = 0; $i < $code_length; ++$i ) {
				if ( ord( $code[ $i ] ) < ord( $range[0][ $i ] ) || ord( $code[ $i ] ) > ord( $range[1][ $i ] ) ) {
					$matches = false;
					break;
				}
			}
			if ( $matches ) {
				++$count;
			}
		}
		return $count;
	}

	/**
	 * Decodes text bytes using only the selected font's explicit mapping.
	 *
	 * @since 1.0.0
	 * @param string $bytes Text-showing bytes.
	 * @param array  $font Font mapping descriptor.
	 * @return string Faithful supported UTF-8 text.
	 * @throws RuntimeException For unmapped or ambiguous characters.
	 */
	private function vwv_characters( $bytes, $font ) {
		$standard_latin = isset( $font['standard_latin'] );
		if ( $standard_latin || isset( $font['winansi'] ) ) {
			$unmapped = $standard_latin ? '/[^\x20-\x7e]/' : '/[\x7f\x81\x8d\x8f\x90\x9d]/';
			if ( preg_match( $unmapped, $bytes ) ) {
				throw new RuntimeException( 'encoding' );
			}
			$text        = '';
			$byte_length = strlen( $bytes );
			for ( $offset = 0; $offset < $byte_length; $offset += 4096 ) {
				$this->vwv_budget();
				$chunk = substr( $bytes, $offset, 4096 );
				// The printable StandardEncoding subset uses curly quotes at 0x27 and 0x60.
				$part = $standard_latin ? str_replace( array( "\x27", "\x60" ), array( "\u{2019}", "\u{2018}" ), $chunk ) : mb_convert_encoding( $chunk, 'UTF-8', 'Windows-1252' );
				if ( strlen( $text ) + strlen( $part ) > 2097152 ) {
					throw new RuntimeException( 'limit' );
				}
				$text .= $part;
			}
			return $text;
		}
		$text        = '';
		$byte_length = strlen( $bytes );
		for ( $cursor = 0; $cursor < $byte_length; ) {
			$this->vwv_budget();
			$choices = array();
			for ( $length = 1; $length <= 4 && $cursor + $length <= $byte_length; ++$length ) {
				$code  = substr( $bytes, $cursor, $length );
				$count = $this->vwv_codespace_count( $code, $font['ranges'] );
				if ( $count > 1 ) {
					throw new RuntimeException( 'encoding' );
				}
				if ( $count ) {
					$choices[] = $code;
				}
			}
			if ( 1 !== count( $choices ) || ! isset( $font['map'][ 'x' . bin2hex( $choices[0] ) ] ) ) {
				throw new RuntimeException( 'encoding' );
			}
			$text   .= $font['map'][ 'x' . bin2hex( $choices[0] ) ];
			$cursor += strlen( $choices[0] );
			if ( strlen( $text ) > 2097152 ) {
				throw new RuntimeException( 'limit' );
			}
		}
		return $text;
	}

	/**
	 * Appends text within the cumulative output-work budget.
	 *
	 * @since 1.0.0
	 * @param string $text Output updated in place.
	 * @param string $addition New output bytes.
	 * @param bool   $count Optional. Count newly generated bytes, not a form copy.
	 * @throws RuntimeException When output exceeds its limit.
	 */
	private function vwv_append( &$text, $addition, $count = true ) {
		if ( $count ) {
			$this->vwv_text_bytes += strlen( $addition );
		}
		if ( $this->vwv_text_bytes > 2097152 || strlen( $text ) + strlen( $addition ) > 2097152 ) {
			throw new RuntimeException( 'limit' );
		}
		$text .= $addition;
	}

	/**
	 * Checks the exact typed operands of a supported text operation.
	 *
	 * @since 1.0.0
	 * @param array $operands Parsed operands.
	 * @param array $types Required internal types in order.
	 * @throws RuntimeException For a malformed operation.
	 */
	private function vwv_operands( $operands, $types ) {
		if ( count( $operands ) !== count( $types ) ) {
			throw new RuntimeException( 'malformed' );
		}
		foreach ( $types as $index => $type ) {
			if ( $type !== $operands[ $index ]['t'] ) {
				throw new RuntimeException( 'malformed' );
			}
		}
	}

	/**
	 * Extracts text-showing operators and bounded Form XObject invocations.
	 *
	 * Non-text graphics operators are recognized but never executed. Text follows
	 * content order with explicit line/spacing hints; visual layout is not rebuilt.
	 *
	 * @since 1.0.0
	 * @param string $content Decoded page/form content.
	 * @param array  $resources Current resources.
	 * @param array  $forms Active form stream offsets.
	 * @param int    $depth Current form recursion depth.
	 * @param array  $font Optional. Inherited graphics-state font.
	 * @return string UTF-8 text.
	 * @throws RuntimeException For unsupported or malformed content.
	 */
	private function vwv_content( $content, $resources, $forms, $depth, $font = array() ) {
		if ( $depth > 16 ) {
			throw new RuntimeException( 'limit' );
		}
		$cursor   = 0;
		$operands = array();
		$text     = '';
		$inside   = false;
		$stack    = array();
		$line_y   = null;
		$graphics = array( 'cm', 'w', 'J', 'j', 'M', 'd', 'ri', 'i', 'gs', 'm', 'l', 'c', 'v', 'y', 'h', 're', 'S', 's', 'f', 'F', 'f*', 'B', 'B*', 'b', 'b*', 'n', 'W', 'W*', 'CS', 'cs', 'SC', 'SCN', 'sc', 'scn', 'G', 'g', 'RG', 'rg', 'K', 'k', 'sh', 'MP', 'DP', 'BMC', 'BDC', 'EMC', 'BX', 'EX', 'd0', 'd1' );
		while ( true ) {
			$this->vwv_space( $content, $cursor );
			if ( $cursor >= strlen( $content ) ) {
				break;
			}
			$token = $this->vwv_value( $content, $cursor, 0, false );
			if ( 'word' !== $token['t'] ) {
				$operands[] = $token;
				if ( count( $operands ) > 64 ) {
					throw new RuntimeException( 'limit' );
				}
				continue;
			}
			$operator = $token['v'];
			if ( in_array( $operator, array( 'BI', 'ID', 'EI' ), true ) ) {
				throw new RuntimeException( 'unsupported' );
			}
			if ( 'BT' === $operator || 'ET' === $operator ) {
				$this->vwv_operands( $operands, array() );
				if ( ( 'BT' === $operator && $inside ) || ( 'ET' === $operator && ! $inside ) ) {
					throw new RuntimeException( 'malformed' );
				}
				$inside = 'BT' === $operator;
				$line_y = null;
				if ( ! $inside ) {
					$this->vwv_append( $text, "\n" );
				}
			} elseif ( 'q' === $operator || 'Q' === $operator ) {
				$this->vwv_operands( $operands, array() );
				if ( 'q' === $operator ) {
					if ( count( $stack ) >= 32 ) {
						throw new RuntimeException( 'limit' );
					}
					$stack[] = $font;
				} else {
					if ( ! $stack ) {
						throw new RuntimeException( 'malformed' );
					}
					$font = array_pop( $stack );
				}
			} elseif ( 'Tf' === $operator ) {
				$this->vwv_operands( $operands, array( 'name', 'number' ) );
				$font = $this->vwv_font( $resources, $operands[0]['v'] );
			} elseif ( in_array( $operator, array( 'Tj', 'TJ', "'", '"' ), true ) ) {
				if ( ! $inside || ! $font ) {
					throw new RuntimeException( 'encoding' );
				}
				if ( 'TJ' === $operator ) {
					$this->vwv_operands( $operands, array( 'array' ) );
					foreach ( $operands[0]['v'] as $part ) {
						if ( 'string' === $part['t'] ) {
							$this->vwv_append( $text, $this->vwv_characters( $part['v'], $font ) );
						} elseif ( 'number' === $part['t'] ) {
							if ( $part['v'] <= -120 ) {
								$this->vwv_append( $text, ' ' );
							}
						} else {
							throw new RuntimeException( 'malformed' );
						}
					}
				} else {
					$this->vwv_operands( $operands, '"' === $operator ? array( 'number', 'number', 'string' ) : array( 'string' ) );
					if ( 'Tj' !== $operator ) {
						$this->vwv_append( $text, "\n" );
					}
					$this->vwv_append( $text, $this->vwv_characters( $operands[ count( $operands ) - 1 ]['v'], $font ) );
				}
			} elseif ( in_array( $operator, array( 'Tm', 'Td', 'TD', 'T*' ), true ) ) {
				if ( ! $inside ) {
					throw new RuntimeException( 'malformed' );
				}
				$this->vwv_operands( $operands, 'Tm' === $operator ? array_fill( 0, 6, 'number' ) : ( 'T*' === $operator ? array() : array( 'number', 'number' ) ) );
				if ( 'Tm' === $operator ) {
					$y = $operands[5]['v'];
					if ( null !== $line_y && abs( $line_y - $y ) > 0.1 ) {
						$this->vwv_append( $text, "\n" );
					}
					$line_y = $y;
				} elseif ( 'T*' === $operator || 0.0 !== (float) $operands[1]['v'] ) {
					$this->vwv_append( $text, "\n" );
				} elseif ( 0.0 !== (float) $operands[0]['v'] ) {
					$this->vwv_append( $text, ' ' );
				}
			} elseif ( in_array( $operator, array( 'Tc', 'Tw', 'Tz', 'TL', 'Tr', 'Ts' ), true ) ) {
				$this->vwv_operands( $operands, array( 'number' ) );
			} elseif ( 'Do' === $operator ) {
				$this->vwv_operands( $operands, array( 'name' ) );
				$xobjects = isset( $resources['XObject'] ) ? $this->vwv_dictionary( $resources['XObject'] ) : array();
				if ( ! isset( $xobjects[ $operands[0]['v'] ] ) ) {
					throw new RuntimeException( 'malformed' );
				}
				$object = $this->vwv_resolve( $xobjects[ $operands[0]['v'] ] );
				$dict   = $this->vwv_dictionary( $object );
				if ( 'stream' !== $object['t'] ) {
					throw new RuntimeException( 'malformed' );
				}
				if ( 'Form' === $this->vwv_named( $dict, 'Subtype' ) ) {
					if ( isset( $forms[ $object['offset'] ] ) ) {
						throw new RuntimeException( 'malformed' );
					}
					$children                      = $forms;
					$children[ $object['offset'] ] = true;
					$form_resources                = isset( $dict['Resources'] ) ? $this->vwv_dictionary( $dict['Resources'] ) : $resources;
					$form_text                     = $this->vwv_content( $this->vwv_stream( $object ), $form_resources, $children, $depth + 1, $font );
					$this->vwv_append( $text, $form_text, false );
				} elseif ( 'Image' !== $this->vwv_named( $dict, 'Subtype' ) ) {
					throw new RuntimeException( 'unsupported' );
				}
			} elseif ( in_array( $operator, $graphics, true ) ) {
				if ( 'gs' === $operator ) {
					$this->vwv_operands( $operands, array( 'name' ) );
					$states = isset( $resources['ExtGState'] ) ? $this->vwv_dictionary( $resources['ExtGState'] ) : array();
					if ( ! isset( $states[ $operands[0]['v'] ] ) ) {
						throw new RuntimeException( 'malformed' );
					}
					$state = $this->vwv_dictionary( $states[ $operands[0]['v'] ] );
					if ( isset( $state['Font'] ) ) {
						throw new RuntimeException( 'unsupported' );
					}
				}
				if ( 'BDC' === $operator && isset( $operands[1] ) ) {
					$properties = $operands[1];
					if ( 'name' === $properties['t'] ) {
						$named = isset( $resources['Properties'] ) ? $this->vwv_dictionary( $resources['Properties'] ) : array();
						if ( ! isset( $named[ $properties['v'] ] ) ) {
							throw new RuntimeException( 'malformed' );
						}
						$properties = $named[ $properties['v'] ];
					}
					$properties = $this->vwv_dictionary( $properties );
					if ( isset( $properties['ActualText'] ) ) {
						throw new RuntimeException( 'unsupported' );
					}
				}
			} else {
				throw new RuntimeException( 'unsupported' );
			}
			$operands = array();
		}
		if ( $inside || $operands || $stack ) {
			throw new RuntimeException( 'malformed' );
		}
		return $text;
	}
}
