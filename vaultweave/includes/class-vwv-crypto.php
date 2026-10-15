<?php
/**
 * Versioned authenticated file encryption with private atomic publication.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Streams trusted local files without persisting a key or replacing a source.
 *
 * @since 1.0.0
 */
final class VWV_Crypto {

	/**
	 * Encrypts a source into a new immutable authenticated container.
	 *
	 * @since 1.0.0
	 * @param string $source Trusted existing absolute local file.
	 * @param string $destination New absolute path in a server-denied directory.
	 * @param string $key Exactly 32 secret binary bytes, owned by the caller.
	 * @param array  $limits Optional chunk_bytes/max_bytes, default 1 MiB/1 GiB.
	 * @return array|WP_Error Internal sizes, hashes and destination or safe failure.
	 */
	public static function vwv_encrypt( string $source, string $destination, string $key, array $limits = array() ): array|WP_Error {
		return self::vwv_transform( $source, $destination, $key, $limits, false );
	}

	/**
	 * Publishes plaintext only after the complete container authenticates.
	 *
	 * @since 1.0.0
	 * @param string $source Trusted existing encrypted container.
	 * @param string $destination New absolute path in a server-denied directory.
	 * @param string $key Exactly 32 secret binary bytes, owned by the caller.
	 * @param array  $limits Optional maximum plaintext bytes, default 1 GiB.
	 * @return array|WP_Error Internal sizes, hashes and destination or safe failure.
	 */
	public static function vwv_decrypt( string $source, string $destination, string $key, array $limits = array() ): array|WP_Error {
		return self::vwv_transform( $source, $destination, $key, $limits, true );
	}

	/**
	 * Validates trusted paths and performs one bounded authenticated transform.
	 *
	 * @since 1.0.0
	 * @param string $source Trusted local source.
	 * @param string $destination Exclusive final path.
	 * @param string $key Caller-owned secret.
	 * @param array  $limits Typed processing limits.
	 * @param bool   $decrypt Whether to decrypt instead of encrypt.
	 * @return array|WP_Error Complete metadata or a safe failure.
	 */
	private static function vwv_transform( string $source, string $destination, string $key, array $limits, bool $decrypt ): array|WP_Error {
		if ( ! extension_loaded( 'sodium' ) || ! function_exists( 'sodium_crypto_secretstream_xchacha20poly1305_init_push' ) ) {
			return self::vwv_error( 'dependency' );
		}
		if ( 32 !== strlen( $key ) ) {
			return self::vwv_error( 'key' );
		}
		$maximum = $limits['max_bytes'] ?? 1073741824;
		$chunk   = $limits['chunk_bytes'] ?? 1048576;
		if ( ! is_int( $maximum ) || 0 > $maximum || 17179869184 < $maximum || ! is_int( $chunk ) || 4096 > $chunk || 4194304 < $chunk ) {
			return self::vwv_error( 'limits' );
		}
		$paths = self::vwv_paths( $source, $destination );
		if ( is_wp_error( $paths ) ) {
			return $paths;
		}
		$filesystem    = self::vwv_filesystem();
		$partial       = '';
		$partial_owned = false;
		$reader        = null;
		$writer        = null;
		$state         = '';
		try {
			$reader = new SplFileObject( $paths['source'], 'rb' );
			if ( ! $reader->flock( LOCK_SH | LOCK_NB ) ) {
				return self::vwv_error( 'busy' );
			}
			$size            = $reader->fstat()['size'];
			$container_bound = $maximum + (int) ceil( $maximum / 4096 ) * 21 + 57;
			if ( ! is_int( $size ) || 0 > $size || ( $decrypt ? $container_bound : $maximum ) < $size ) {
				return self::vwv_error( 'size' );
			}
			$before = hash_file( 'sha256', $paths['source'] );
			if ( ! is_string( $before ) ) {
				return self::vwv_error( 'read' );
			}
			$partial       = $paths['directory'] . DIRECTORY_SEPARATOR . '.vwv-crypto-' . bin2hex( random_bytes( 16 ) ) . '.partial';
			$writer        = new SplFileObject( $partial, 'x+b' );
			$partial_owned = true;
			if ( ! $filesystem->chmod( $partial, 0600 ) ) {
				return self::vwv_error( 'write' );
			}
			$plain_hash  = hash_init( 'sha256' );
			$cipher_hash = hash_init( 'sha256' );
			$plain_size  = 0;
			$cipher_size = 0;
			$magic       = "VWVENC\x01\n";
			if ( $decrypt ) {
				$header = self::vwv_read( $reader, 36 );
				if ( ! is_string( $header ) || substr( $header, 0, 8 ) !== $magic ) {
					return self::vwv_error( 'format' );
				}
				$chunk = unpack( 'Nsize', substr( $header, 8, 4 ) )['size'];
				if ( 4096 > $chunk || 4194304 < $chunk ) {
					return self::vwv_error( 'format' );
				}
				$state = sodium_crypto_secretstream_xchacha20poly1305_init_pull( substr( $header, 12, 24 ), $key );
			} else {
				$created = sodium_crypto_secretstream_xchacha20poly1305_init_push( $key );
				$state   = $created[0];
				$header  = $magic . pack( 'N', $chunk ) . $created[1];
				if ( ! self::vwv_write( $writer, $header ) ) {
					return self::vwv_error( 'write' );
				}
			}
			hash_update( $cipher_hash, $header );
			$cipher_size = 36;
			$sequence    = 0;
			$final       = false;
			while ( ! $final ) {
				if ( 4294967295 <= $sequence ) {
					return self::vwv_error( 'size' );
				}
				$aad = $header . pack( 'N', $sequence );
				if ( $decrypt ) {
					$length = self::vwv_read( $reader, 4 );
					if ( ! is_string( $length ) ) {
						return self::vwv_error( 'authentication' );
					}
					$count = unpack( 'Nsize', $length )['size'];
					if ( 17 > $count || $chunk + 17 < $count ) {
						return self::vwv_error( 'authentication' );
					}
					$cipher = self::vwv_read( $reader, $count );
					if ( ! is_string( $cipher ) ) {
						return self::vwv_error( 'authentication' );
					}
					$opened = sodium_crypto_secretstream_xchacha20poly1305_pull( $state, $cipher, $aad );
					if ( false === $opened ) {
						return self::vwv_error( 'authentication' );
					}
					$plain = $opened[0];
					$tag   = $opened[1];
					$final = SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL === $tag;
					if ( ( $final && ( '' !== $plain || '' !== $reader->fread( 1 ) ) ) || ( ! $final && ( SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE !== $tag || '' === $plain ) ) ) {
						return self::vwv_error( 'authentication' );
					}
					if ( $maximum - $plain_size < strlen( $plain ) || ! self::vwv_write( $writer, $plain ) ) {
						return self::vwv_error( 'size' );
					}
				} else {
					$plain = $reader->fread( $chunk );
					if ( '' === $plain && ! $reader->eof() ) {
						return self::vwv_error( 'read' );
					}
					$final = '' === $plain;
					if ( $maximum - $plain_size < strlen( $plain ) ) {
						return self::vwv_error( 'size' );
					}
					$cipher = sodium_crypto_secretstream_xchacha20poly1305_push( $state, $plain, $aad, $final ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE );
					$length = pack( 'N', strlen( $cipher ) );
					if ( ! self::vwv_write( $writer, $length . $cipher ) ) {
						return self::vwv_error( 'write' );
					}
				}
				hash_update( $plain_hash, $plain );
				hash_update( $cipher_hash, $length . $cipher );
				$plain_size  += strlen( $plain );
				$cipher_size += 4 + strlen( $cipher );
				++$sequence;
			}
			$plain_digest  = hash_final( $plain_hash );
			$cipher_digest = hash_final( $cipher_hash );
			$after         = hash_file( 'sha256', $paths['source'] );
			if ( ! is_string( $after ) || ! hash_equals( $before, $after ) || ! hash_equals( $before, $decrypt ? $cipher_digest : $plain_digest ) || ! $writer->fflush() ) {
				return self::vwv_error( 'integrity' );
			}
			$writer = null;
			if ( file_exists( $paths['destination'] ) || is_link( $paths['destination'] ) || ! link( $partial, $paths['destination'] ) ) {
				return self::vwv_error( 'publish' );
			}
			return array(
				'path'              => $paths['destination'],
				'format'            => 'vwv-secretstream-v1',
				'plaintext_size'    => $plain_size,
				'ciphertext_size'   => $cipher_size,
				'plaintext_sha256'  => $plain_digest,
				'ciphertext_sha256' => $cipher_digest,
				'source_unchanged'  => true,
			);
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'processing' );
		} finally {
			$writer = null;
			if ( $reader instanceof SplFileObject ) {
				$reader->flock( LOCK_UN );
			}
			$reader = null;
			if ( '' !== $state ) {
				sodium_memzero( $state );
			}
			sodium_memzero( $key );
			if ( $partial_owned && '' !== $partial && is_file( $partial ) ) {
				$filesystem->delete( $partial, false, 'f' );
			}
		}
	}

	/**
	 * Reads exactly one bounded binary field without buffering the complete file.
	 *
	 * @since 1.0.0
	 * @param SplFileObject $reader Open source stream.
	 * @param int           $length Required bytes.
	 * @return string|false Exact bytes or incomplete input.
	 */
	private static function vwv_read( SplFileObject $reader, int $length ): string|false {
		$value    = '';
		$received = 0;
		while ( $received < $length ) {
			$part = $reader->fread( $length - strlen( $value ) );
			if ( '' === $part ) {
				return false;
			}
			$value    .= $part;
			$received += strlen( $part );
		}
		return $value;
	}

	/**
	 * Handles short writes and refuses a stalled destination.
	 *
	 * @since 1.0.0
	 * @param SplFileObject $writer Exclusive private output stream.
	 * @param string        $bytes Exact bounded bytes.
	 * @return bool Whether every byte was accepted.
	 */
	private static function vwv_write( SplFileObject $writer, string $bytes ): bool {
		$offset = 0;
		$length = strlen( $bytes );
		while ( $offset < $length ) {
			$count = $writer->fwrite( substr( $bytes, $offset ) );
			if ( false === $count || 0 >= $count ) {
				return false;
			}
			$offset += $count;
		}
		return true;
	}

	/**
	 * Resolves local-only paths without accepting wrappers or overwrite targets.
	 *
	 * @since 1.0.0
	 * @param string $source Trusted absolute source.
	 * @param string $destination New safe basename in an existing private parent.
	 * @return array|WP_Error Resolved paths or explicit denial.
	 */
	private static function vwv_paths( string $source, string $destination ): array|WP_Error {
		foreach ( array( $source, $destination ) as $path ) {
			if ( '' === $path || 4096 < strlen( $path ) || preg_match( '/[\x00-\x1f\x7f]/', $path ) || str_contains( $path, '://' ) || ! preg_match( '~^(?:[A-Za-z]:[\\\\/]|/)~', $path ) ) {
				return self::vwv_error( 'path' );
			}
		}
		$real_source = realpath( $source );
		$directory   = realpath( dirname( $destination ) );
		$name        = basename( str_replace( '\\', '/', $destination ) );
		if ( false === $real_source || ! is_file( $real_source ) || is_link( $source ) || false === $directory || ! is_dir( $directory ) || ! preg_match( '/^[A-Za-z0-9][A-Za-z0-9_.-]{0,159}$/D', $name ) || str_ends_with( $name, '.' ) || file_exists( $destination ) || is_link( $destination ) ) {
			return self::vwv_error( 'path' );
		}
		return array(
			'source'      => $real_source,
			'directory'   => $directory,
			'destination' => $directory . DIRECTORY_SEPARATOR . $name,
		);
	}

	/**
	 * Uses core direct filesystem operations for local permissions and cleanup.
	 *
	 * @since 1.0.0
	 * @return WP_Filesystem_Direct Core local filesystem object.
	 */
	private static function vwv_filesystem(): WP_Filesystem_Direct {
		if ( ! class_exists( 'WP_Filesystem_Direct' ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
		}
		return new WP_Filesystem_Direct( null );
	}

	/**
	 * Returns a safe error without plaintext, key or server path disclosure.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable recovery reason.
	 * @return WP_Error Failure preserving the original and unpublished destination.
	 */
	private static function vwv_error( string $reason ): WP_Error {
		return new WP_Error(
			'vwv_crypto_' . $reason,
			__( 'The protected file could not be transformed safely. The original is retained.', 'vaultweave' ),
			array(
				'reason'              => $reason,
				'source_retained'     => true,
				'plaintext_published' => false,
			)
		);
	}
}
