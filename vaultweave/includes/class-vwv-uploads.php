<?php
/**
 * Current-owner resumable uploads with private pending publication.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Treats verified part receipts and immutable native bytes as upload evidence.
 *
 * @since 1.0.0
 */
final class VWV_Uploads {

	/**
	 * Exact request-owned private part destination during the native upload call.
	 *
	 * @var string
	 */
	private static $vwv_upload_directory = '';

	/**
	 * Server-generated part filename; never the browser filename.
	 *
	 * @var string
	 */
	private static $vwv_upload_name = '';

	/**
	 * Original publishing session retained only while its native tail executes.
	 *
	 * @var array
	 */
	private static $vwv_publication = array();

	/**
	 * Derives current facts only from the original private publishing frame.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Current factual source tuple, without its secret.
	 */
	public static function vwv_publication_context() {
		$frame = self::$vwv_publication;
		if ( ! $frame ) {
			return self::vwv_error( 'publication_uncertain' );
		}
		$entry = self::vwv_session( $frame['id'], $frame['secret'] );
		if ( is_wp_error( $entry ) || $entry !== $frame['entry'] || 'publishing' !== $entry['status'] || ! self::vwv_hex( $entry['sha256'], 64 ) ) {
			return self::vwv_error( 'publication_uncertain' );
		}
		$facts = array();
		foreach ( array( 'owner', 'title', 'description', 'name', 'mime', 'size', 'sha256', 'operation' ) as $key ) {
			$facts[ $key ] = $entry[ $key ];
		}
		$facts['session'] = $frame['id'];
		$facts['source']  = self::vwv_source( $frame['id'], $entry );
		$facts['file']    = $frame['file'];
		return $facts;
	}

	/**
	 * Initializes only an absent fixed default for the original pending upload.
	 *
	 * Native getters and provider observation stay outside the retrying CAS.
	 *
	 * @since 1.0.0
	 * @param int $file Actual private pending file selected by the native path.
	 * @return array|WP_Error Saved Admission state, or conservative refusal.
	 */
	public static function vwv_initialize_publication( int $file ) {
		$facts = self::vwv_publication_context();
		$frame = self::$vwv_publication;
		if ( is_wp_error( $facts ) || ( 0 !== $facts['file'] && $file !== $facts['file'] ) || ! self::vwv_partial( $file, $frame['id'], $frame['entry'] ) ) {
			return self::vwv_error( 'publication_uncertain' );
		}
		$record      = VWV_Store::vwv_record( $file );
		$state       = VWV_Admission::vwv_read();
		$observation = is_wp_error( $state ) ? $state : self::vwv_upload_observe( $state, $frame['id'], $frame['entry'] );
		if ( is_wp_error( $record ) || is_wp_error( $observation ) || array_key_exists( $file, $state['policies'] ) || ( ! is_array( $state['workflows']['events'] ?? array() ) || array_key_exists( $file, $state['workflows']['events'] ?? array() ) ) ) {
			if ( is_array( $observation ) ) {
				self::vwv_bot_forget( $observation['scope'] );
			}
			return self::vwv_error( 'publication_uncertain' );
		}
		try {
			if ( self::vwv_publication_context() !== $facts || VWV_Store::vwv_record( $file ) !== $record || ! self::vwv_partial( $file, $frame['id'], $frame['entry'] ) ) {
				return self::vwv_error( 'publication_uncertain' );
			}
			$result = VWV_Admission::vwv_change(
				static function ( $candidate ) use ( $file, $state, $frame, $observation ) {
					if ( ( $candidate['uploads'] ?? null ) !== ( $state['uploads'] ?? null ) || array_key_exists( $file, $candidate['policies'] ) || ( ! is_array( $candidate['workflows']['events'] ?? array() ) || array_key_exists( $file, $candidate['workflows']['events'] ?? array() ) ) || is_wp_error( self::vwv_upload_current( $candidate, $frame['entry'], $observation ) ) ) {
						return self::vwv_error( 'publication_uncertain' );
					}
					$candidate['policies'][ $file ] = VWV_Policy::vwv_defaults();
					return $candidate;
				}
			);
		} finally {
			self::vwv_bot_forget( $observation['scope'] );
		}
		$current = VWV_Admission::vwv_read();
		if ( is_wp_error( $result ) || is_wp_error( $current ) || self::vwv_publication_context() !== $facts || VWV_Store::vwv_record( $file ) !== $record || ! self::vwv_partial( $file, $frame['id'], $frame['entry'] ) || ( $current['policies'][ $file ] ?? null ) !== VWV_Policy::vwv_defaults() || ( ! is_array( $current['workflows']['events'] ?? array() ) || array_key_exists( $file, $current['workflows']['events'] ?? array() ) ) ) {
			return self::vwv_error( 'publication_uncertain' );
		}
		return $result;
	}

	/**
	 * Runs one original import or the uniquely selected existing partial tail.
	 *
	 * @since 1.0.0
	 * @param string $id Original session identifier.
	 * @param string $secret Original same-session secret.
	 * @param array  $entry Exact validated publishing session.
	 * @param int    $file Existing unique partial file, or zero for fresh intake.
	 * @return array|WP_Error Original completion result, or uncertain publication.
	 */
	private static function vwv_publish( $id, $secret, array $entry, int $file = 0 ) {
		if ( self::$vwv_publication || self::vwv_session( $id, $secret ) !== $entry ) {
			return self::vwv_error( 'publication_uncertain' );
		}
		self::$vwv_publication = array(
			'id'     => $id,
			'secret' => $secret,
			'entry'  => $entry,
			'file'   => $file,
		);
		try {
			try {
				$file = $file ? VWV_Vault::vwv_resume_upload() : VWV_Vault::vwv_import(
					self::vwv_source( $id, $entry ),
					array(
						'owner'       => $entry['owner'],
						'title'       => $entry['title'],
						'description' => $entry['description'],
					),
					true
				);
			} catch ( Throwable $exception ) {
				return self::vwv_error( 'publication_uncertain' );
			}
			if ( ! is_int( $file ) || ! self::vwv_proof( $file, $id, $entry ) ) {
				return self::vwv_error( 'publication_uncertain' );
			}
			return self::vwv_complete( $id, $secret, $entry, $file );
		} finally {
			self::$vwv_publication = array();
		}
	}

	/**
	 * Detects another manifest referring to the same original assembly source.
	 *
	 * @since 1.0.0
	 * @param int    $file Actual native candidate.
	 * @param string $id Original session identifier.
	 * @param array  $entry Exact publishing session.
	 * @return bool Whether an unsupported related partial makes recovery uncertain.
	 */
	private static function vwv_publication_reference( int $file, $id, array $entry ) {
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $record ) || ! is_array( $record['versions'] ?? null ) ) {
			return false;
		}
		$source = self::vwv_source( $id, $entry );
		foreach ( $record['versions'] as $version ) {
			foreach ( is_array( $version['members'] ?? null ) ? $version['members'] : array() as $member ) {
				if ( is_array( $member ) && ( $member['original'] ?? null ) === $source ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Matches only the original single-member pending manifest and both copies.
	 *
	 * @since 1.0.0
	 * @param int    $file Actual native candidate.
	 * @param string $id Original session identifier.
	 * @param array  $entry Exact publishing session.
	 * @return bool Whether the narrowly recoverable partial is intact.
	 */
	private static function vwv_partial( int $file, $id, array $entry ) {
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $record ) || 'private' !== get_post_status( $file ) || $record['owner'] !== $entry['owner'] || 'pending' !== ( $record['status'] ?? null ) || 0 !== ( $record['attachment_id'] ?? null ) || array() !== ( $record['fields'] ?? null ) || ( array_key_exists( 'integration', $record ) && array() !== $record['integration'] ) || $record['title'] !== $entry['title'] || $record['description'] !== $entry['description'] || ! is_array( $record['versions'] ?? null ) || 1 !== count( $record['versions'] ) ) {
			return false;
		}
		$version = $record['versions'][ $record['current'] ?? '' ] ?? null;
		if ( ! is_array( $version ) || ( $version['id'] ?? null ) !== $record['current'] || ! is_array( $version['members'] ?? null ) || 1 !== count( $version['members'] ) ) {
			return false;
		}
		$member = reset( $version['members'] );
		$source = self::vwv_source( $id, $entry );
		$target = VWV_Vault::vwv_root() . '/' . ( $member['path'] ?? '' );
		return VWV_Vault::vwv_valid_member( $member ) && $source === $member['original'] && $member['name'] === $entry['name'] && $member['mime'] === $entry['mime'] && $member['size'] === $entry['size'] && $member['sha256'] === $entry['sha256'] && str_starts_with( $member['path'], $record['current'] . '/' ) && self::vwv_contained( $source ) && self::vwv_contained( $target ) && self::vwv_bytes( $source, $entry['size'], $entry['sha256'] ) && self::vwv_bytes( $target, $entry['size'], $entry['sha256'] );
	}

	/**
	 * Returns fixed resource bounds, subject to lower current native settings.
	 *
	 * @since 1.0.0
	 * @return array Fixed upload limits.
	 */
	public static function vwv_limits() {
		return array(
			'bytes'          => 67108864,
			'part_bytes'     => 2097152,
			'parts'          => 32,
			'owner_sessions' => 10,
			'sessions'       => 100,
			'state_bytes'    => 1048576,
		);
	}

	/**
	 * Starts a fixed-size multipart session for the actual signed-in cookie subject.
	 *
	 * @since 1.0.0
	 * @param array  $metadata Exact name, size, optional title and description.
	 * @param string $gate_handle Genuine selected upload preparation, empty when Off.
	 * @return array|WP_Error Opaque session and one-time secret, or denied input.
	 */
	public static function vwv_start( array $metadata, string $gate_handle = '' ) {
		return self::vwv_begin( $metadata, false, $gate_handle );
	}

	/**
	 * Derives native upload identity and configuration without accepting an actor claim.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Current subject, session binding and native size/type settings.
	 */
	private static function vwv_context() {
		$actor    = get_current_user_id();
		$cookie   = wp_get_session_token();
		$settings = VWV_Store::vwv_settings();
		if ( ! $actor || ! is_string( $cookie ) || '' === $cookie || ( ! current_user_can( 'upload_vwv' ) && ! current_user_can( 'manage_vwv' ) ) || ! is_int( $settings['max_upload_mb'] ?? null ) || $settings['max_upload_mb'] < 1 || ! is_string( $settings['allowed_extensions'] ?? null ) || strlen( $settings['allowed_extensions'] ) > 4096 ) {
			return self::vwv_error( 'permission' );
		}
		return array(
			'owner'      => $actor,
			'binding'    => hash_hmac( 'sha256', $cookie, wp_salt( 'auth' ) ),
			'maximum'    => min( 67108864, $settings['max_upload_mb'] * 1048576 ),
			'extensions' => array_map( 'trim', explode( ',', $settings['allowed_extensions'] ) ),
			'config'     => hash( 'sha256', wp_json_encode( array( $settings['max_upload_mb'], $settings['allowed_extensions'] ) ) ),
		);
	}

	/**
	 * Reserves an upload without external effects in the Admission callback.
	 *
	 * @since 1.0.0
	 * @param array  $metadata Exact bounded metadata.
	 * @param bool   $whole Whether this is a server-derived genuine whole-file upload.
	 * @param string $gate_handle Genuine selected upload preparation, empty when Off.
	 * @param string $content Actual whole-file source digest or empty multipart value.
	 * @return array|WP_Error New opaque handle.
	 */
	private static function vwv_begin( array $metadata, $whole, string $gate_handle = '', string $content = '' ) {
		$context     = self::vwv_context();
		$name        = $metadata['name'] ?? '';
		$size        = $metadata['size'] ?? 0;
		$title       = $metadata['title'] ?? '';
		$description = $metadata['description'] ?? '';
		if ( is_wp_error( $context ) || array_diff( array_keys( $metadata ), array( 'name', 'size', 'title', 'description' ) ) || ! is_string( $name ) || strlen( $name ) > 160 || '' === $name || sanitize_file_name( $name ) !== $name || wp_basename( $name ) !== $name || str_contains( $name, '\\' ) || ! is_int( $size ) || $size < 1 || $size > $context['maximum'] || ! is_string( $title ) || strlen( $title ) > 160 || sanitize_text_field( $title ) !== $title || ! is_string( $description ) || strlen( $description ) > 16000 ) {
			return self::vwv_error( 'metadata' );
		}
		if ( ! mb_check_encoding( $name, 'UTF-8' ) || ! mb_check_encoding( $title, 'UTF-8' ) || ! mb_check_encoding( $description, 'UTF-8' ) ) {
			return self::vwv_error( 'metadata' );
		}
		$extension = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
		$type      = wp_check_filetype( $name );
		if ( ! in_array( $extension, $context['extensions'], true ) || in_array( $extension, array( 'php', 'phtml', 'phar', 'cgi', 'exe', 'bat', 'cmd', 'ps1' ), true ) || empty( $type['type'] ) ) {
			return self::vwv_error( 'type' );
		}
		$prepared = VWV_Vault::vwv_prepare();
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		$id       = bin2hex( random_bytes( 16 ) );
		$secret   = bin2hex( random_bytes( 32 ) );
		$chunk    = $whole ? $size : 2097152;
		$now      = time();
		$entry    = array(
			'owner'       => $context['owner'],
			'binding'     => $context['binding'],
			'config'      => $context['config'],
			'digest'      => self::vwv_digest( $secret ),
			'name'        => $name,
			'size'        => $size,
			'mime'        => $type['type'],
			'title'       => '' === trim( $title ) ? $name : $title,
			'description' => wp_kses_post( $description ),
			'chunk'       => $chunk,
			'count'       => (int) ceil( $size / $chunk ),
			'created'     => $now,
			'touched'     => $now,
			'status'      => 'receiving',
			'parts'       => array(),
			'operation'   => '',
			'sha256'      => '',
			'file'        => 0,
			'version'     => '',
		);
		$state    = VWV_Admission::vwv_read();
		$uploads  = $state instanceof WP_Error ? $state : self::vwv_state( $state );
		$provider = $state instanceof WP_Error ? $state : self::vwv_upload_provider( $state );
		if ( $uploads instanceof WP_Error || $provider instanceof WP_Error || ( $whole && ! self::vwv_hex( $content, 64 ) ) ) {
			return self::vwv_bot_error( 'state' );
		}
		if ( 'none' !== $provider && ! is_callable( array( 'VWV_Gate_Runtime', 'vwv_upload_consume_state' ) ) ) {
			return self::vwv_bot_error( 'verification_required' );
		}
		$scope = self::vwv_upload_scope( $state, $context, $entry, $whole, $content );
		if ( $scope instanceof WP_Error ) {
			return $scope;
		}
		try {
			$changed = VWV_Admission::vwv_change(
				static function ( $candidate ) use ( $id, $entry, $state, $uploads, $scope, $provider, $gate_handle, $whole, $content ) {
					if ( array_key_exists( 'uploads', $candidate ) !== array_key_exists( 'uploads', $state ) || ( $candidate['uploads'] ?? null ) !== ( $state['uploads'] ?? null ) || self::vwv_bot_candidate( $candidate, $scope ) instanceof WP_Error ) {
						return self::vwv_bot_error( 'changed' );
					}
					$owned = 0;
					foreach ( $uploads['sessions'] as $session ) {
						if ( $session['owner'] === $entry['owner'] ) {
							++$owned;
						}
					}
					if ( $owned >= 10 || count( $uploads['sessions'] ) >= 100 || isset( $uploads['sessions'][ $id ] ) || isset( $uploads['retired'][ $id ] ) || isset( $uploads['expired'][ $id ] ) ) {
						return self::vwv_bot_error( 'capacity' );
					}
					$next = $uploads;
					$row  = $entry;
					if ( 'none' !== $provider ) {
						if ( '' === $gate_handle ) {
							return self::vwv_bot_error( 'verification_required' );
						}
						$consumed = VWV_Gate_Runtime::vwv_upload_consume_state( $candidate, $gate_handle, $scope );
						if ( $consumed instanceof WP_Error ) {
							return $consumed;
						}
						$candidate  = $consumed['state'];
						$row['bot'] = self::vwv_upload_bind( $id, $entry, $consumed['evidence'], $whole, $content );
					}
					$next['sessions'][ $id ] = $row;
					return self::vwv_upload_next( $candidate, $next );
				}
			);
		} finally {
			self::vwv_bot_forget( $scope );
		}
		if ( is_wp_error( $changed ) ) {
			return $changed;
		}
		$directory = self::vwv_directory( $id );
		if ( file_exists( $directory ) || ! wp_mkdir_p( $directory ) || ! self::vwv_contained( $directory ) ) {
			return self::vwv_error( 'directory' );
		}
		return is_wp_error( $changed ) ? $changed : array(
			'session'    => $id,
			'secret'     => $secret,
			'size'       => $size,
			'part_bytes' => $chunk,
			'parts'      => $entry['count'],
		);
	}

	/**
	 * Receives an exact genuine HTTP part, rejecting foreign subjects and changed replay.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque session identifier.
	 * @param string $secret One-time returned session secret.
	 * @param int    $index Zero-based fixed part index.
	 * @param array  $upload Genuine PHP upload metadata.
	 * @return array|WP_Error Actual verified part progress.
	 */
	public static function vwv_part( $id, $secret, $index, array $upload ) {
		$entry = self::vwv_session( $id, $secret );
		if ( is_wp_error( $entry ) && 'vwv_upload_expired' === $entry->get_error_code() ) {
			return $entry;
		}
		if ( is_wp_error( $entry ) || ! is_int( $index ) || $index < 0 || $index >= $entry['count'] || 'receiving' !== $entry['status'] || ! is_string( $upload['tmp_name'] ?? null ) || ! is_uploaded_file( $upload['tmp_name'] ) || UPLOAD_ERR_OK !== ( $upload['error'] ?? null ) ) {
			return self::vwv_error( 'part' );
		}
		$size = min( $entry['chunk'], $entry['size'] - $index * $entry['chunk'] );
		$path = $upload['tmp_name'];
		$hash = hash_file( 'sha256', $path );
		if ( filesize( $path ) !== $size || ! is_string( $hash ) ) {
			return self::vwv_error( 'part_size' );
		}
		$part = $entry['parts'][ $index ] ?? null;
		if ( null !== $part ) {
			if ( $part['size'] !== $size || ! hash_equals( $part['sha256'], $hash ) ) {
				return self::vwv_error( 'part_replay' );
			}
			$target = self::vwv_part_path( $id, $index, $part['claim'] );
			if ( ! self::vwv_bytes( $target, $size, $hash ) ) {
				return self::vwv_error( 'part_uncertain' );
			}
			if ( 'complete' === $part['status'] ) {
				return self::vwv_status( $id, $secret );
			}
		} else {
			$part                    = array(
				'status' => 'writing',
				'claim'  => bin2hex( random_bytes( 16 ) ),
				'size'   => $size,
				'sha256' => $hash,
			);
			$next                    = $entry;
			$next['parts'][ $index ] = $part;
			$result                  = self::vwv_replace( $id, $entry, $next );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
			$entry   = $result;
			$target  = self::vwv_part_path( $id, $index, $part['claim'] );
			$current = self::vwv_session( $id, $secret );
			if ( $current instanceof WP_Error || $current !== $entry ) {
				return self::vwv_bot_error( 'verification_required' );
			}
			if ( ! self::vwv_contained( dirname( $target ) ) || file_exists( $target ) || ! self::vwv_receive( $upload, $target, $size ) || ! self::vwv_bytes( $target, $size, $hash ) ) {
				return self::vwv_error( 'part_uncertain' );
			}
		}
		$next                              = $entry;
		$next['parts'][ $index ]['status'] = 'complete';
		$result                            = self::vwv_replace( $id, $entry, $next );
		return is_wp_error( $result ) ? $result : self::vwv_status( $id, $secret );
	}

	/**
	 * Uses the native WordPress upload API solely inside the already denied private part root.
	 *
	 * A part is not a complete file: MIME is checked against the assembled original
	 * before publication, while this call enforces genuine native uploaded bytes.
	 *
	 * @since 1.0.0
	 * @param array  $upload Genuine PHP upload structure.
	 * @param string $target Server-reserved immutable part path.
	 * @param int    $size Exact server-derived part size.
	 * @return bool Whether native upload produced exactly the reserved private path.
	 */
	private static function vwv_receive( array $upload, $target, $size ) {
		if ( ! function_exists( 'wp_handle_upload' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		self::$vwv_upload_directory = dirname( $target );
		self::$vwv_upload_name      = wp_basename( $target );
		$upload['name']             = self::$vwv_upload_name;
		$upload['size']             = $size;
		$upload['type']             = 'application/octet-stream';
		add_filter( 'upload_dir', array( __CLASS__, 'vwv_upload_directory' ), PHP_INT_MAX );
		try {
			$result = wp_handle_upload(
				$upload,
				array(
					'test_form'                => false,
					'test_type'                => false,
					'unique_filename_callback' => array( __CLASS__, 'vwv_upload_filename' ),
				)
			);
			return is_array( $result ) && empty( $result['error'] ) && ( $result['file'] ?? null ) === $target;
		} finally {
			remove_filter( 'upload_dir', array( __CLASS__, 'vwv_upload_directory' ), PHP_INT_MAX );
			self::$vwv_upload_directory = '';
			self::$vwv_upload_name      = '';
			wp_upload_dir( null, false, true );
		}
	}

	/**
	 * Supplies only this request's verified private directory to WordPress uploads.
	 *
	 * @since 1.0.0
	 * @param array $directory Native upload directory descriptor.
	 * @return array Private destination or explicit failure, never public fallback.
	 */
	public static function vwv_upload_directory( array $directory ) {
		if ( '' === self::$vwv_upload_directory || ! self::vwv_contained( self::$vwv_upload_directory ) ) {
			$directory['error'] = __( 'Private part storage is unavailable.', 'vaultweave' );
			return $directory;
		}
		$directory['path']    = self::$vwv_upload_directory;
		$directory['basedir'] = self::$vwv_upload_directory;
		$directory['subdir']  = '';
		$directory['url']     = content_url( '/vaultweave-private/incoming/' );
		$directory['baseurl'] = $directory['url'];
		return $directory;
	}

	/**
	 * Returns the exact reserved part name during the native upload operation only.
	 *
	 * @since 1.0.0
	 * @param string $directory Native destination directory.
	 * @param string $filename Native sanitized proposed filename.
	 * @param string $extension Native dotted extension.
	 * @return string Server-derived part filename.
	 */
	public static function vwv_upload_filename( $directory, $filename, $extension ) {
		return self::$vwv_upload_directory === $directory && '' !== self::$vwv_upload_name && self::$vwv_upload_name === $filename && '.bin' === $extension ? self::$vwv_upload_name : 'vwv-unavailable.bin';
	}

	/**
	 * Returns actual received bytes and retained phase without granting delivery.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque session identifier.
	 * @param string $secret Exact session secret.
	 * @return array|WP_Error Safe current progress.
	 */
	public static function vwv_status( $id, $secret ) {
		$entry = self::vwv_session( $id, $secret );
		if ( is_wp_error( $entry ) ) {
			return $entry;
		}
		if ( 'complete' === $entry['status'] && ! self::vwv_completion( $id, $entry ) ) {
			return self::vwv_error( 'completion_integrity' );
		}
		$received = 0;
		$parts    = array();
		foreach ( $entry['parts'] as $index => $part ) {
			if ( 'complete' === $part['status'] ) {
				if ( ! self::vwv_bytes( self::vwv_part_path( $id, $index, $part['claim'] ), $part['size'], $part['sha256'] ) ) {
					return self::vwv_error( 'part_integrity' );
				}
				$received += $part['size'];
				$parts[]   = $index;
			}
		}
		return array(
			'session'        => $id,
			'status'         => $entry['status'],
			'name'           => $entry['name'],
			'size'           => $entry['size'],
			'received'       => $received,
			'complete_parts' => $parts,
			'part_bytes'     => $entry['chunk'],
			'parts'          => $entry['count'],
			'file'           => $entry['file'],
		);
	}

	/**
	 * Assembles verified parts once and publishes only a private pending-review record.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque session identifier.
	 * @param string $secret Exact session secret.
	 * @return array|WP_Error Actual native pending result or retained uncertainty.
	 */
	public static function vwv_finish( $id, $secret ) {
		$entry = self::vwv_session( $id, $secret );
		if ( is_wp_error( $entry ) ) {
			return $entry;
		}
		if ( 'complete' === $entry['status'] ) {
			return self::vwv_status( $id, $secret );
		}
		if ( 'receiving' !== $entry['status'] ) {
			return self::vwv_reconcile( $id, $secret );
		}
		if ( count( $entry['parts'] ) !== $entry['count'] ) {
			return self::vwv_error( 'parts_missing' );
		}
		foreach ( $entry['parts'] as $index => $part ) {
			if ( 'complete' !== $part['status'] || ! self::vwv_bytes( self::vwv_part_path( $id, $index, $part['claim'] ), $part['size'], $part['sha256'] ) ) {
				return self::vwv_error( 'part_integrity' );
			}
		}
		$next              = $entry;
		$next['status']    = 'assembling';
		$next['operation'] = bin2hex( random_bytes( 32 ) );
		$claimed           = self::vwv_replace( $id, $entry, $next );
		if ( is_wp_error( $claimed ) ) {
			return $claimed;
		}
		$entry   = $claimed;
		$current = self::vwv_session( $id, $secret );
		if ( $current instanceof WP_Error || $current !== $entry ) {
			return self::vwv_bot_error( 'verification_required' );
		}
		$source    = self::vwv_source( $id, $entry );
		$directory = dirname( $source );
		if ( file_exists( $directory ) || ! wp_mkdir_p( $directory ) || ! self::vwv_contained( $directory ) ) {
			return self::vwv_error( 'assembly_uncertain' );
		}
		try {
			$stream = new SplFileObject( $source, 'x+b' );
		} catch ( RuntimeException $exception ) {
			return self::vwv_error( 'assembly_uncertain' );
		}
		$deadline = microtime( true ) + 20;
		$good     = true;
		try {
			for ( $index = 0; $index < $entry['count']; ++$index ) {
				$part = $entry['parts'][ $index ];
				$path = self::vwv_part_path( $id, $index, $part['claim'] );
				if ( microtime( true ) > $deadline || ! self::vwv_bytes( $path, $part['size'], $part['sha256'] ) ) {
					$good = false;
					break;
				}
				$input     = new SplFileObject( $path, 'rb' );
				$part_hash = hash_init( 'sha256' );
				$remaining = $part['size'];
				while ( $remaining > 0 && $good ) {
					$buffer = $input->fread( min( 1048576, $remaining ) );
					$length = strlen( $buffer );
					if ( 0 === $length || microtime( true ) > $deadline ) {
						$good = false;
						break;
					}
					$offset = 0;
					hash_update( $part_hash, $buffer );
					while ( $offset < $length ) {
						$written = $stream->fwrite( substr( $buffer, $offset ) );
						if ( false === $written || 0 === $written || microtime( true ) > $deadline ) {
							$good = false;
							break;
						}
						$offset += $written;
					}
					$remaining -= $length;
				}
				unset( $input );
				$good = $good && hash_equals( $part['sha256'], hash_final( $part_hash ) );
				if ( ! $good ) {
					break;
				}
			}
		} catch ( RuntimeException $exception ) {
			$good = false;
		} finally {
			$good = $stream->fflush() && $good;
			unset( $stream );
		}
		$type = wp_check_filetype_and_ext( $source, $entry['name'] );
		$hash = hash_file( 'sha256', $source );
		if ( ! $good || filesize( $source ) !== $entry['size'] || ! is_string( $hash ) || ( $type['type'] ?? null ) !== $entry['mime'] || microtime( true ) > $deadline ) {
			return self::vwv_error( 'assembly_integrity' );
		}
		if ( isset( $entry['bot'] ) && $entry['bot']['whole'] && ! hash_equals( $entry['bot']['content'], $hash ) ) {
			return self::vwv_error( 'assembly_integrity' );
		}
		$next           = $entry;
		$next['status'] = 'publishing';
		$next['sha256'] = $hash;
		$claimed        = self::vwv_replace( $id, $entry, $next );
		if ( is_wp_error( $claimed ) ) {
			return $claimed;
		}
		$entry   = $claimed;
		$current = self::vwv_session( $id, $secret );
		if ( is_wp_error( $current ) || $current !== $entry || ! self::vwv_bytes( $source, $entry['size'], $hash ) ) {
			return self::vwv_error( 'publication_uncertain' );
		}
		return self::vwv_publish( $id, $secret, $entry );
	}

	/**
	 * Reconciles only an existing exact native publication; never starts another import.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque session identifier.
	 * @param string $secret Exact session secret.
	 * @return array|WP_Error Proven native completion or explicit uncertainty.
	 */
	public static function vwv_reconcile( $id, $secret ) {
		$entry = self::vwv_session( $id, $secret );
		if ( is_wp_error( $entry ) ) {
			return $entry;
		}
		if ( 'complete' === $entry['status'] ) {
			return self::vwv_status( $id, $secret );
		}
		if ( 'publishing' !== $entry['status'] || ! self::vwv_hex( $entry['sha256'], 64 ) ) {
			return self::vwv_error( 'publication_uncertain' );
		}
		$found   = array();
		$partial = array();
		$count   = 0;
		for ( $page = 1; $page <= 6; ++$page ) {
			$ids = get_posts(
				array(
					'post_type'        => 'vwv_file',
					'post_status'      => 'private',
					'author'           => $entry['owner'],
					'posts_per_page'   => 100,
					'paged'            => $page,
					'fields'           => 'ids',
					'orderby'          => 'ID',
					'order'            => 'DESC',
					'suppress_filters' => false,
					'no_found_rows'    => true,
				)
			);
			foreach ( $ids as $file ) {
				if ( ++$count > 500 ) {
					return self::vwv_error( 'reconcile_scope' );
				}
				if ( self::vwv_proof( (int) $file, $id, $entry ) ) {
					$found[] = (int) $file;
				} elseif ( self::vwv_partial( (int) $file, $id, $entry ) ) {
					$partial[] = (int) $file;
				} elseif ( self::vwv_publication_reference( (int) $file, $id, $entry ) ) {
					return self::vwv_error( 'publication_uncertain' );
				}
			}
			if ( count( $ids ) < 100 ) {
				break;
			}
		}
		if ( 1 !== count( $found ) + count( $partial ) ) {
			return self::vwv_error( 'publication_uncertain' );
		}
		return $partial ? self::vwv_publish( $id, $secret, $entry, $partial[0] ) : self::vwv_complete( $id, $secret, $entry, $found[0] );
	}

	/**
	 * Verifies the exact native private record, current generation and original-path identity.
	 *
	 * @since 1.0.0
	 * @param int    $file Candidate native file ID.
	 * @param string $id Reserved upload session.
	 * @param array  $entry Reserved publication identity.
	 * @return bool Genuine immutable pending publication.
	 */
	private static function vwv_proof( $file, $id, array $entry ) {
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $record ) || 'private' !== get_post_status( $file ) || $record['owner'] !== $entry['owner'] || 'pending_review' !== ( $record['status'] ?? null ) || $record['title'] !== $entry['title'] || $record['description'] !== $entry['description'] || ! is_array( $record['versions'] ?? null ) || 1 !== count( $record['versions'] ) ) {
			return false;
		}
		$version = $record['versions'][ $record['current'] ?? '' ] ?? null;
		if ( ! is_array( $version ) || ( $version['id'] ?? null ) !== $record['current'] || ! is_array( $version['members'] ?? null ) || 1 !== count( $version['members'] ) ) {
			return false;
		}
		$member = reset( $version['members'] );
		return VWV_Vault::vwv_valid_member( $member ) && self::vwv_source( $id, $entry ) === $member['original'] && $member['name'] === $entry['name'] && $member['mime'] === $entry['mime'] && $member['size'] === $entry['size'] && $member['sha256'] === $entry['sha256'] && str_starts_with( $member['path'], $record['current'] . '/' ) && self::vwv_bytes( VWV_Vault::vwv_root() . '/' . $member['path'], $entry['size'], $entry['sha256'] );
	}

	/**
	 * Rechecks the actual retained native receipt and immutable uploaded generation.
	 *
	 * Later approval or replacement does not turn this receipt into byte authority.
	 *
	 * @since 1.0.0
	 * @param string $id Exact current-owner upload session.
	 * @param array  $entry Complete durable receipt.
	 * @return bool Actual native uploaded bytes and operation still exist.
	 */
	private static function vwv_completion( $id, array $entry ) {
		$record = VWV_Store::vwv_record( $entry['file'] );
		if ( is_wp_error( $record ) || 'private' !== get_post_status( $entry['file'] ) || $record['owner'] !== $entry['owner'] || ! in_array( $record['status'] ?? null, array( 'pending_review', 'protected' ), true ) ) {
			return false;
		}
		$receipt = array(
			'session'   => $id,
			'operation' => $entry['operation'],
			'owner'     => $entry['owner'],
			'version'   => $entry['version'],
			'sha256'    => $entry['sha256'],
			'size'      => $entry['size'],
		);
		$members = $record['versions'][ $entry['version'] ]['members'] ?? null;
		if ( ( $record['integration']['upload'] ?? null ) !== $receipt || ! is_array( $members ) || 1 !== count( $members ) ) {
			return false;
		}
		$member = reset( $members );
		if ( 'protected' === $record['status'] ) {
			$identity = VWV_File_Runtime::vwv_identity( $entry['file'], $entry['version'], $member['id'] ?? '' );
			return is_array( $identity ) && VWV_Vault::vwv_valid_member( $member ) && self::vwv_source( $id, $entry ) === $member['original'] && $member['name'] === $entry['name'] && $member['mime'] === $entry['mime'] && $identity['size'] === $entry['size'] && $identity['sha256'] === $entry['sha256'];
		}
		return VWV_Vault::vwv_valid_member( $member ) && self::vwv_source( $id, $entry ) === $member['original'] && $member['name'] === $entry['name'] && $member['mime'] === $entry['mime'] && $member['size'] === $entry['size'] && $member['sha256'] === $entry['sha256'] && str_starts_with( $member['path'], $entry['version'] . '/' ) && self::vwv_bytes( VWV_Vault::vwv_root() . '/' . $member['path'], $entry['size'], $entry['sha256'] );
	}

	/**
	 * Attaches a verified receipt without overwriting other integration metadata.
	 *
	 * @since 1.0.0
	 * @param string $id Upload session.
	 * @param string $secret Bound secret.
	 * @param array  $entry Exact publishing candidate.
	 * @param int    $file Proven native result.
	 * @return array|WP_Error Current safe completed progress.
	 */
	private static function vwv_complete( $id, $secret, array $entry, $file ) {
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( self::vwv_session( $id, $secret ) ) || ! self::vwv_proof( $file, $id, $entry ) ) {
			return self::vwv_error( 'publication_uncertain' );
		}
		$receipt = array(
			'session'   => $id,
			'operation' => $entry['operation'],
			'owner'     => $entry['owner'],
			'version'   => $record['current'],
			'sha256'    => $entry['sha256'],
			'size'      => $entry['size'],
		);
		$saved   = VWV_Store::vwv_mutate_record(
			$file,
			static function ( $candidate ) use ( $record, $receipt ) {
				if ( $candidate['owner'] !== $record['owner'] || 'pending_review' !== ( $candidate['status'] ?? null ) || ( $candidate['current'] ?? null ) !== $record['current'] || ( $candidate['versions'] ?? null ) !== $record['versions'] || ! is_array( $candidate['integration'] ?? array() ) ) {
					return self::vwv_error( 'publication_uncertain' );
				}
				$integration = $candidate['integration'] ?? array();
				if ( isset( $integration['upload'] ) && $integration['upload'] !== $receipt ) {
					return self::vwv_error( 'publication_uncertain' );
				}
				$integration['upload'] = $receipt;
				return array( 'integration' => $integration );
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$next            = $entry;
		$next['status']  = 'complete';
		$next['file']    = $file;
		$next['version'] = $record['current'];
		$changed         = self::vwv_replace( $id, $entry, $next );
		return is_wp_error( $changed ) ? $changed : self::vwv_status( $id, $secret );
	}

	/**
	 * Composes the same lifecycle for a genuine non-JavaScript whole-file request.
	 *
	 * @since 1.0.0
	 * @param array  $upload Native PHP upload, not a caller-supplied local path.
	 * @param array  $metadata Optional native title and description.
	 * @param string $gate_handle Genuine selected upload preparation, empty when Off.
	 * @return array|WP_Error Actual pending file result.
	 */
	public static function vwv_single( array $upload, array $metadata = array(), string $gate_handle = '' ) {
		if ( ! is_string( $upload['tmp_name'] ?? null ) || ! is_uploaded_file( $upload['tmp_name'] ) || ! is_string( $upload['name'] ?? null ) || ! is_int( $upload['size'] ?? null ) || array_diff( array_keys( $metadata ), array( 'title', 'description' ) ) ) {
			return self::vwv_error( 'upload' );
		}
		$content = hash_file( 'sha256', $upload['tmp_name'] );
		if ( ! is_string( $content ) ) {
			return self::vwv_error( 'upload' );
		}
		$metadata['name'] = $upload['name'];
		$metadata['size'] = $upload['size'];
		$session          = self::vwv_begin( $metadata, true, $gate_handle, $content );
		if ( is_wp_error( $session ) ) {
			return $session;
		}
		$received = self::vwv_part( $session['session'], $session['secret'], 0, $upload );
		return is_wp_error( $received ) ? $received : self::vwv_finish( $session['session'], $session['secret'] );
	}

	/**
	 * Approves only an exact current pending manifest after genuine internal-byte verification.
	 *
	 * @since 1.0.0
	 * @param int    $file Pending native file.
	 * @param string $expected Exact current generation displayed to the manager.
	 * @return array|WP_Error Published native record; existing policies are preserved.
	 */
	public static function vwv_approve( $file, $expected ) {
		if ( ! is_int( $file ) || $file < 1 ) {
			return self::vwv_error( 'approval' );
		}
		$actor  = get_current_user_id();
		$record = VWV_Store::vwv_record( $file );
		if ( ! get_current_user_id() || ! current_user_can( 'manage_vwv' ) || is_wp_error( $record ) || ! self::vwv_hex( $expected, 24 ) || ( $record['current'] ?? null ) !== $expected || 'pending_review' !== ( $record['status'] ?? null ) || 'private' !== get_post_status( $file ) || ! is_array( $record['versions'] ?? null ) || count( $record['versions'] ) > 200 ) {
			return self::vwv_error( 'approval' );
		}
		$deadline = microtime( true ) + 20;
		$count    = 0;
		foreach ( $record['versions'] as $version => $entry ) {
			if ( ! self::vwv_hex( $version, 24 ) || ! is_array( $entry['members'] ?? null ) || ! $entry['members'] ) {
				return self::vwv_error( 'approval_integrity' );
			}
			foreach ( $entry['members'] as $member ) {
				if ( ++$count > 1000 || microtime( true ) > $deadline || ! VWV_Vault::vwv_valid_member( $member ) || ! str_starts_with( $member['path'], $version . '/' ) || ! self::vwv_bytes( VWV_Vault::vwv_root() . '/' . $member['path'], $member['size'], $member['sha256'] ) ) {
					return self::vwv_error( 'approval_integrity' );
				}
			}
		}
		if ( ! $count || ! isset( $record['versions'][ $expected ] ) ) {
			return self::vwv_error( 'approval_integrity' );
		}
		$saved = VWV_Store::vwv_notice_record(
			$file,
			static function ( $candidate ) use ( $record, $expected, $actor ) {
				if ( get_current_user_id() !== $actor || ! current_user_can( 'manage_vwv' ) || ( $candidate['owner'] ?? null ) !== $record['owner'] || 'pending_review' !== ( $candidate['status'] ?? null ) || ( $candidate['current'] ?? null ) !== $expected || ( $candidate['versions'] ?? null ) !== $record['versions'] ) {
					return self::vwv_error( 'approval_changed' );
				}
				return array( 'status' => 'protected' );
			},
			array(
				'kind'      => 'upload',
				'operation' => 'approval:' . $expected,
				'first'     => true,
			)
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_array( $state ) && ( empty( $state['file_services']['encryption'] ) || empty( $state['file_services']['auto_encrypt'] ) ) ) {
			return $saved;
		}
		$selection = array();
		foreach ( $record['versions'] as $version => $entry ) {
			foreach ( $entry['members'] as $member ) {
				$selection[] = array(
					'version' => $version,
					'member'  => $member['id'],
				);
			}
		}
		$encrypted = VWV_File_Runtime::vwv_automatic( $file, $selection );
		return is_wp_error( $encrypted ) ? new WP_Error( 'vwv_automatic_encryption_review', __( 'The approval was saved. Automatic encryption needs review; do not repeat the approval.', 'vaultweave' ), array( 'file' => $file ) ) : $saved;
	}

	/**
	 * Releases only explicitly selected completed session receipts owned by the current subject.
	 *
	 * Native protected files and private recovery bytes are never deleted here.
	 *
	 * @since 1.0.0
	 * @param array $ids At most ten exact completed session IDs.
	 * @return array|WP_Error Released receipt count.
	 */
	public static function vwv_forget( array $ids ) {
		$context = self::vwv_context();
		if ( is_wp_error( $context ) || ! $ids || count( $ids ) > 10 || ! array_is_list( $ids ) ) {
			return self::vwv_error( 'forget' );
		}
		foreach ( $ids as $id ) {
			if ( ! self::vwv_hex( $id, 32 ) ) {
				return self::vwv_error( 'forget' );
			}
		}
		$now    = time();
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $ids, $context, $now ) {
				$uploads = self::vwv_state( $state );
				if ( is_wp_error( $uploads ) ) {
					return $uploads;
				}
				$retired = $uploads['retired'] ?? array();
				if ( count( $ids ) > 100 - count( $retired ) ) {
					return self::vwv_error( 'forget_capacity' );
				}
				foreach ( $ids as $id ) {
					$entry = $uploads['sessions'][ $id ] ?? null;
					if ( ! is_array( $entry ) || $entry['owner'] !== $context['owner'] || 'complete' !== $entry['status'] ) {
						return self::vwv_error( 'forget' );
					}
					$receipt = self::vwv_retire_complete( $entry, $now );
					if ( is_wp_error( $receipt ) ) {
						return $receipt;
					}
					$retired[ $id ] = $receipt;
					unset( $uploads['sessions'][ $id ] );
				}
				$uploads['retired'] = $retired;
				return self::vwv_next( $state, $uploads );
			}
		);
		return is_wp_error( $result ) ? $result : array( 'released' => count( array_unique( $ids ) ) );
	}

	/**
	 * Retires stale upload sessions and removes only their proved part files.
	 *
	 * @since 1.0.0
	 * @param int   $job_id Exact executing native maintenance job.
	 * @param array $payload Immutable native job payload.
	 * @return array|WP_Error Actual bounded retention outcome.
	 */
	public static function vwv_prune( int $job_id, array $payload ) {
		$owns_job = static function () use ( $job_id, $payload ) {
			return class_exists( 'VWV_Maintenance', false ) && VWV_Maintenance::vwv_retention_executor() && VWV_Jobs::vwv_is_executing_identity( 'maintenance', $job_id, $payload );
		};
		$days     = self::vwv_retention_days();
		if ( ! $owns_job() || ! is_int( $days ) || $days < 0 || $days > 3650 ) {
			return self::vwv_error( 'retention_claim' );
		}

		$result = array(
			'backfilled' => 0,
			'retired'    => 0,
			'files'      => 0,
			'bytes'      => 0,
			'review'     => 0,
		);
		if ( 0 === $days ) {
			return $result;
		}

		$state   = VWV_Admission::vwv_read();
		$uploads = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $uploads ) ) {
			return $uploads;
		}
		if ( empty( $uploads['sessions'] ) && empty( $uploads['retired'] ) && empty( $uploads['expired'] ) ) {
			return $result;
		}

		$now      = time();
		$cutoff   = $now - $days * DAY_IN_SECONDS;
		$deadline = microtime( true ) + 20;
		$boundary = self::vwv_retention_boundary();
		if ( null === $boundary ) {
			++$result['review'];
			return $result;
		}
		$filesystem = self::vwv_retention_filesystem();
		if ( null === $filesystem ) {
			++$result['review'];
			return $result;
		}
		$guard = static function () use ( $owns_job, $days, $boundary, $deadline, $filesystem ) {
			return microtime( true ) <= $deadline && $owns_job() && self::vwv_retention_days() === $days
				&& self::vwv_retention_boundary() === $boundary && ( $GLOBALS['wp_filesystem'] ?? null ) === $filesystem;
		};

		$next = $uploads;
		foreach ( $uploads['expired'] ?? array() as $id => $receipt ) {
			if ( $receipt['retired_at'] <= $now - DAY_IN_SECONDS ) {
				unset( $next['expired'][ $id ] );
			}
		}
		if ( $next !== $uploads ) {
			$uploads = self::vwv_retention_save( $uploads, $next, $guard );
			if ( is_wp_error( $uploads ) ) {
				return $uploads;
			}
		}

		$remaining = 2;
		foreach ( array_keys( self::vwv_retention_order( $uploads['retired'] ?? array(), $now ) ) as $id ) {
			if ( 0 === $remaining || microtime( true ) > $deadline ) {
				break;
			}
			$receipt = $uploads['retired'][ $id ] ?? null;
			if ( null === $receipt ) {
				continue;
			}
			if ( isset( $receipt['work'] ) || $receipt['retired_at'] > $now ) {
				++$result['review'];
				continue;
			}
			--$remaining;
			$uploads = self::vwv_retention_collect( $id, $uploads, $job_id, $guard, $filesystem, $result );
			if ( is_wp_error( $uploads ) ) {
				return $uploads;
			}
		}

		$remaining = 2;
		foreach ( array_keys( self::vwv_retention_order( $uploads['sessions'], $now ) ) as $id ) {
			if ( 0 === $remaining || microtime( true ) > $deadline ) {
				break;
			}
			$entry = $uploads['sessions'][ $id ] ?? null;
			if ( null === $entry || ! in_array( $entry['status'], array( 'receiving', 'complete' ), true ) || in_array( 'writing', array_column( $entry['parts'], 'status' ), true )
				|| ( 'receiving' === $entry['status'] && '' !== $entry['sha256'] ) ) {
				continue;
			}
			if ( ! isset( $entry['touched'] ) ) {
				$next                               = $uploads;
				$next['sessions'][ $id ]['touched'] = max( $now, $entry['created'] );
				$uploads                            = self::vwv_retention_save( $uploads, $next, $guard );
				if ( is_wp_error( $uploads ) ) {
					return $uploads;
				}
				++$result['backfilled'];
				--$remaining;
				continue;
			}
			if ( $entry['touched'] >= $cutoff ) {
				continue;
			}
			--$remaining;
			$uploads = self::vwv_retention_retire( $id, $uploads, $now, $guard, $result );
			if ( is_wp_error( $uploads ) ) {
				return $uploads;
			}
			if ( isset( $uploads['retired'][ $id ] ) ) {
				$uploads = self::vwv_retention_collect( $id, $uploads, $job_id, $guard, $filesystem, $result );
				if ( is_wp_error( $uploads ) ) {
					return $uploads;
				}
			}
		}
		return $result;
	}

	/**
	 * Removes verified resumable payloads before uninstall removes their Admission provenance.
	 *
	 * @since 1.0.0
	 * @param array $state Exact current Admission snapshot owned by uninstall.
	 * @return bool Whether all recorded private upload payloads are safely absent.
	 */
	public static function vwv_uninstall_payloads( array $state ): bool {
		if ( ! self::vwv_uninstall_current( $state ) ) {
			return false;
		}
		$uploads = self::vwv_state( $state );
		if ( is_wp_error( $uploads ) ) {
			return false;
		}
		$rows = $uploads['sessions'] + ( $uploads['retired'] ?? array() );
		if ( ! $rows ) {
			return true;
		}
		foreach ( $rows as $row ) {
			$status = $row['status'] ?? '';
			if ( isset( $row['work'] ) || in_array( $status, array( 'assembling', 'publishing' ), true )
				|| in_array( 'writing', array_column( $row['parts'], 'status' ), true )
				|| ( 'receiving' === $status && '' !== $row['sha256'] )
				|| ( 'complete' === $status && count( $row['parts'] ) !== $row['count'] ) ) {
				return false;
			}
		}
		$boundary = self::vwv_retention_boundary();
		if ( null === $boundary ) {
			return false;
		}
		$plan = array();
		foreach ( $rows as $id => $row ) {
			$files = self::vwv_uninstall_inventory( $id, $row );
			if ( null === $files ) {
				return false;
			}
			$plan[ $id ] = $files;
		}
		$filesystem = null;
		foreach ( $plan as $files ) {
			$identities = array();
			foreach ( $files as $path => $part ) {
				$identity = self::vwv_retention_identity( $path, $part );
				if ( null === $identity ) {
					return false;
				}
				$identities[ $path ] = $identity;
			}
			foreach ( $files as $path => $part ) {
				$filesystem ??= self::vwv_retention_filesystem();
				if ( null === $filesystem || self::vwv_retention_identity( $path, $part ) !== $identities[ $path ]
					|| ! self::vwv_uninstall_current( $state ) || self::vwv_retention_boundary() !== $boundary
					|| ( $GLOBALS['wp_filesystem'] ?? null ) !== $filesystem ) {
					return false;
				}
				try {
					$deleted = $filesystem->delete( $path, false, 'f' );
				} catch ( Throwable $error ) {
					return false;
				}
				clearstatcache( true, $path );
				if ( ! $deleted || file_exists( $path ) || is_link( $path ) ) {
					return false;
				}
			}
		}
		foreach ( $rows as $id => $row ) {
			if ( array() !== self::vwv_uninstall_inventory( $id, $row ) ) {
				return false;
			}
		}
		return self::vwv_uninstall_current( $state ) && self::vwv_retention_boundary() === $boundary;
	}

	/**
	 * Confirms native uninstall opt-in and the exact current Admission snapshot.
	 *
	 * @since 1.0.0
	 * @param array $state Exact prior Admission snapshot.
	 * @return bool Whether the uninstall still owns that snapshot.
	 */
	private static function vwv_uninstall_current( array $state ): bool {
		if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
			return false;
		}
		wp_cache_delete( 'vwv_settings', 'options' );
		$settings = get_option( 'vwv_settings' );
		return is_array( $settings ) && true === ( $settings['delete_on_uninstall'] ?? false )
			&& VWV_Admission::vwv_read() === $state;
	}

	/**
	 * Lists present, recorded payload paths inside a single private upload receipt.
	 *
	 * @since 1.0.0
	 * @param string $id Validated native session ID.
	 * @param array  $row Validated live or retired upload receipt.
	 * @return array|null Present payload identity descriptors or an unproved inventory.
	 */
	private static function vwv_uninstall_inventory( string $id, array $row ): ?array {
		$directory = self::vwv_directory( $id );
		$children  = self::vwv_uninstall_children( $directory );
		if ( null === $children ) {
			return null;
		}
		$known = array();
		foreach ( $row['parts'] as $index => $part ) {
			$path                       = self::vwv_part_path( $id, $index, $part['claim'] );
			$known[ basename( $path ) ] = $part;
		}
		$source    = empty( $row['file'] ) ? '' : self::vwv_source( $id, $row );
		$assembly  = '' === $source ? '' : basename( dirname( $source ) );
		$inventory = array();
		foreach ( array_keys( $children ) as $name ) {
			if ( isset( $known[ $name ] ) ) {
				$inventory[ $directory . '/' . $name ] = $known[ $name ];
			} elseif ( $assembly === $name ) {
				$members = self::vwv_uninstall_children( dirname( $source ) );
				if ( null === $members ) {
					return null;
				}
				if ( isset( $members[ basename( $source ) ] ) ) {
					$inventory[ $source ] = array(
						'size'   => $row['size'],
						'sha256' => $row['sha256'],
					);
				}
			} elseif ( str_starts_with( $name, 'part-' ) || str_starts_with( $name, 'assembly-' ) ) {
				return null;
			}
		}
		return $inventory;
	}

	/**
	 * Enumerates only one exact, nonlinked directory and treats absence as a retry.
	 *
	 * @since 1.0.0
	 * @param string $directory Server-derived upload or assembly directory.
	 * @return array|null Present names or an unproved directory.
	 */
	private static function vwv_uninstall_children( string $directory ): ?array {
		clearstatcache( true, $directory );
		if ( ! is_dir( $directory ) ) {
			return file_exists( $directory ) || is_link( $directory ) || ! is_readable( dirname( $directory ) ) ? null : array();
		}
		if ( ! self::vwv_contained( $directory ) ) {
			return null;
		}
		$children = array();
		try {
			foreach ( new DirectoryIterator( $directory ) as $child ) {
				if ( ! $child->isDot() ) {
					$children[ $child->getFilename() ] = true;
					if ( count( $children ) > 128 ) {
						return null;
					}
				}
			}
		} catch ( Throwable $error ) {
			return null;
		}
		return $children;
	}

	/**
	 * Initializes the normal Direct WordPress filesystem for a stock cron request.
	 *
	 * @since 1.0.0
	 * @return WP_Filesystem_Direct|null The actual supported filesystem or unavailable.
	 */
	private static function vwv_retention_filesystem(): ?WP_Filesystem_Direct {
		global $wp_filesystem;
		if ( ! $wp_filesystem ) {
			if ( ! function_exists( 'WP_Filesystem' ) ) {
				require_once ABSPATH . 'wp-admin/includes/file.php';
			}
			if ( ! WP_Filesystem() ) {
				return null;
			}
		}
		return $wp_filesystem instanceof WP_Filesystem_Direct ? $wp_filesystem : null;
	}

	/**
	 * Refreshes the native non-autoloaded settings before checking the cutoff.
	 *
	 * @since 1.0.0
	 * @return mixed Current configured retention days for validation.
	 */
	private static function vwv_retention_days() {
		wp_cache_delete( 'vwv_settings', 'options' );
		return VWV_Store::vwv_settings()['retention_days'] ?? null;
	}

	/**
	 * Rotates the bounded scan so unavailable entries cannot block later rows.
	 *
	 * @since 1.0.0
	 * @param array $rows Current bounded retained or live rows.
	 * @param int   $now Original batch time.
	 * @return array Current rows starting at this hour's offset.
	 */
	private static function vwv_retention_order( array $rows, int $now ): array {
		if ( ! $rows ) {
			return $rows;
		}
		$offset = intdiv( $now, HOUR_IN_SECONDS ) % count( $rows );
		return array_slice( $rows, $offset, null, true ) + array_slice( $rows, 0, $offset, true );
	}

	/**
	 * Observes the exact initialized ordinary private ingress.
	 *
	 * @since 1.0.0
	 * @return array|null Stable managed boundary identity or unavailable.
	 */
	private static function vwv_retention_boundary(): ?array {
		$root     = VWV_Vault::vwv_root();
		$incoming = $root . '/incoming';
		$rule     = $root . '/.htaccess';
		wp_cache_delete( 'vwv_boundary', 'options' );
		$proof = get_option( 'vwv_boundary' );
		if ( wp_normalize_path( WP_CONTENT_DIR . '/vaultweave-private' ) !== $root || ! is_array( $proof )
			|| ! in_array( $proof['status'] ?? null, array( 403, 404 ), true ) || ! is_int( $proof['checked'] ?? null ) || $proof['checked'] < 1 ) {
			return null;
		}
		$boundary = array();
		foreach ( array( WP_CONTENT_DIR, $root, $incoming, $rule ) as $path ) {
			clearstatcache( true, $path );
			$real = realpath( $path );
			$stat = $real && ! is_link( $path ) ? lstat( $path ) : false;
			if ( ! is_array( $stat ) || wp_normalize_path( $real ) !== wp_normalize_path( $path )
				|| ( $rule === $path ? 0100000 : 0040000 ) !== ( $stat['mode'] & 0170000 ) ) {
				return null;
			}
			$boundary[ $path ] = array( $stat['dev'], $stat['ino'], $stat['mode'] );
		}
		// This is the exact native deny rule written by VWV_Vault::vwv_prepare().
		if ( 1 !== $stat['nlink'] || 177 !== $stat['size'] || '8fede0849e6d6f7fb40e2f23cd7577f135563f8a483d55aba1fa07e249d309e7' !== hash_file( 'sha256', $rule ) ) {
			return null;
		}
		return $boundary;
	}

	/**
	 * Rechecks the exact upload namespace inside the pure Admission compare-and-swap.
	 *
	 * @since 1.0.0
	 * @param array    $before Current upload namespace.
	 * @param array    $next Proposed uploads only.
	 * @param callable $guard Exact current maintenance and boundary authority.
	 * @return array|WP_Error Saved uploads or a safe halt.
	 */
	private static function vwv_retention_save( array $before, array $next, callable $guard ) {
		if ( ! $guard() ) {
			return self::vwv_error( 'retention_claim' );
		}
		$changes = array();
		foreach ( array( 'sessions', 'retired', 'expired' ) as $group ) {
			$previous = $before[ $group ] ?? array();
			$proposed = $next[ $group ] ?? array();
			foreach ( array_keys( $previous + $proposed ) as $id ) {
				$expected    = $previous[ $id ] ?? null;
				$replacement = $proposed[ $id ] ?? null;
				if ( $expected !== $replacement ) {
					$changes[ $group ][ $id ] = array(
						'expected'    => $expected,
						'replacement' => $replacement,
					);
				}
			}
		}

		$changed = VWV_Admission::vwv_change(
			static function ( $state ) use ( $changes ) {
				$current = self::vwv_state( $state );
				if ( is_wp_error( $current ) ) {
					return $current;
				}
				foreach ( $changes as $group => $rows ) {
					foreach ( $rows as $id => $change ) {
						if ( ( $current[ $group ][ $id ] ?? null ) !== $change['expected'] ) {
							return self::vwv_error( 'retention_changed' );
						}
						if ( null === $change['replacement'] ) {
							unset( $current[ $group ][ $id ] );
						} else {
							$current[ $group ][ $id ] = $change['replacement'];
						}
					}
				}
				$candidate = self::vwv_next( $state, $current );
				if ( is_wp_error( $candidate ) ) {
					return $candidate;
				}
				$validated = self::vwv_state( $candidate );
				return is_wp_error( $validated ) ? $validated : $candidate;
			}
		);
		return is_wp_error( $changed ) ? $changed : $changed['uploads'];
	}

	/**
	 * Fences a proved eligible live row without changing any staged or saved bytes.
	 *
	 * @since 1.0.0
	 * @param string   $id Exact live upload ID.
	 * @param array    $uploads Current uploads namespace.
	 * @param int      $now Original trusted batch time.
	 * @param callable $guard Exact current maintenance and boundary authority.
	 * @param array    $result Current observed counts.
	 * @return array|WP_Error Current uploads or a safe halt.
	 */
	private static function vwv_retention_retire( string $id, array $uploads, int $now, callable $guard, array &$result ) {
		$entry    = $uploads['sessions'][ $id ];
		$complete = 'complete' === $entry['status'];
		if ( count( $uploads['retired'] ?? array() ) >= 100 || ( ! $complete && count( $uploads['expired'] ?? array() ) >= 100 ) ) {
			++$result['review'];
			return $uploads;
		}
		if ( $complete ) {
			$receipt = self::vwv_retire_complete( $entry, $now );
			if ( is_wp_error( $receipt ) || null === self::vwv_retention_saved( $id, $receipt ) ) {
				++$result['review'];
				return $uploads;
			}
		} else {
			$receipt = array(
				'reason'     => 'expired',
				'parts'      => self::vwv_retirement_parts( $entry['parts'] ),
				'retired_at' => $now,
			);
		}
		if ( null === self::vwv_retention_inventory( $id, $receipt['parts'] ) ) {
			++$result['review'];
			return $uploads;
		}

		$next = $uploads;
		unset( $next['sessions'][ $id ] );
		if ( $receipt['parts'] ) {
			$next['retired'][ $id ] = $receipt;
		}
		if ( ! $complete ) {
			$next['expired'][ $id ] = array(
				'owner'      => $entry['owner'],
				'binding'    => $entry['binding'],
				'config'     => $entry['config'],
				'digest'     => $entry['digest'],
				'retired_at' => $now,
			);
		}
		$saved = self::vwv_retention_save( $uploads, $next, $guard );
		if ( ! is_wp_error( $saved ) ) {
			++$result['retired'];
		}
		return $saved;
	}

	/**
	 * Preflights every deterministic upload part and rejects unowned part inventory.
	 *
	 * @since 1.0.0
	 * @param string $id Exact session ID.
	 * @param array  $parts Canonical receipt part map.
	 * @return array|null Exact current file identities or unproved inventory.
	 */
	private static function vwv_retention_inventory( string $id, array $parts ): ?array {
		$directory = self::vwv_directory( $id );
		clearstatcache( true, $directory );
		if ( ! is_dir( $directory ) || ! self::vwv_contained( $directory ) ) {
			return null;
		}

		$expected = array();
		foreach ( $parts as $index => $part ) {
			$path    = self::vwv_part_path( $id, $index, $part['claim'] );
			$current = self::vwv_retention_identity( $path, $part );
			if ( null === $current ) {
				return null;
			}
			$expected[ basename( $path ) ] = $current;
		}
		try {
			$scanned = 0;
			foreach ( new DirectoryIterator( $directory ) as $child ) {
				if ( ! $child->isDot() && ( ++$scanned > 128 || ( str_starts_with( $child->getFilename(), 'part-' ) && ! isset( $expected[ $child->getFilename() ] ) ) ) ) {
					return null;
				}
			}
		} catch ( Throwable $error ) {
			return null;
		}

		return $expected;
	}

	/**
	 * Proves stable regular-file identity and exact content for one ordinary part.
	 *
	 * @since 1.0.0
	 * @param string $path Server-derived part path.
	 * @param array  $part Exact immutable part receipt.
	 * @return array|null Stable nonlinked identity or an unproved part.
	 */
	private static function vwv_retention_identity( string $path, array $part ): ?array {
		clearstatcache( true, $path );
		if ( ! is_file( $path ) || ! self::vwv_contained( $path ) ) {
			return null;
		}
		$before = lstat( $path );
		if ( ! is_array( $before ) || 0100000 !== ( $before['mode'] & 0170000 ) || 1 !== $before['nlink'] || $part['size'] !== $before['size']
			|| hash_file( 'sha256', $path ) !== $part['sha256'] ) {
			return null;
		}
		clearstatcache( true, $path );
		$after = is_file( $path ) && ! is_link( $path ) ? lstat( $path ) : false;
		$keys  = array_flip( array( 'dev', 'ino', 'mode', 'nlink', 'size', 'mtime', 'ctime' ) );
		return is_array( $after ) && array_intersect_key( $before, $keys ) === array_intersect_key( $after, $keys ) && self::vwv_contained( $path )
			? array_intersect_key( $after, $keys )
			: null;
	}


	/**
	 * Proves that the exact native saved version and its ordinary local bytes still exist.
	 *
	 * @since 1.0.0
	 * @param string $id Exact retained upload ID.
	 * @param array  $receipt Exact native upload completion reference.
	 * @return array|null Exact local saved version observation or unavailable.
	 */
	private static function vwv_retention_saved( string $id, array $receipt ): ?array {
		wp_cache_delete( $receipt['file'], 'posts' );
		wp_cache_delete( $receipt['file'], 'post_meta' );
		$record = VWV_Store::vwv_record( $receipt['file'] );
		if ( ! is_array( $record ) || ! self::vwv_completion( $id, $receipt ) ) {
			return null;
		}
		$member = $record['versions'][ $receipt['version'] ]['members'][0] ?? null;
		if ( ! is_array( $member ) || ! VWV_Vault::vwv_valid_member( $member ) || ! str_starts_with( $member['path'], $receipt['version'] . '/' ) ) {
			return null;
		}
		$path     = VWV_Vault::vwv_root() . '/' . $member['path'];
		$identity = self::vwv_retention_identity( $path, $receipt );
		return null !== $identity && VWV_Store::vwv_record( $receipt['file'] ) === $record
			? array(
				'record'   => $record,
				'path'     => $path,
				'identity' => $identity,
			)
			: null;
	}

	/**
	 * Rechecks unchanged saved object identity without opening it as a delivery.
	 *
	 * @since 1.0.0
	 * @param int   $file Exact saved file ID.
	 * @param array $saved Earlier exact private member observation.
	 * @return bool Whether its native record and stable local object still agree.
	 */
	private static function vwv_retention_saved_current( int $file, array $saved ): bool {
		wp_cache_delete( $file, 'posts' );
		wp_cache_delete( $file, 'post_meta' );
		clearstatcache( true, $saved['path'] );
		$stat = is_file( $saved['path'] ) && self::vwv_contained( $saved['path'] ) ? lstat( $saved['path'] ) : false;
		return is_array( $stat ) && array_intersect_key( $stat, $saved['identity'] ) === $saved['identity']
			&& 'private' === get_post_status( $file ) && VWV_Store::vwv_record( $file ) === $saved['record'];
	}

	/**
	 * Removes a preflighted terminal inventory once under a durable exact work claim.
	 *
	 * @since 1.0.0
	 * @param string               $id Exact retained upload ID.
	 * @param array                $uploads Current uploads namespace.
	 * @param int                  $job Exact native maintenance job ID.
	 * @param callable             $guard Exact current maintenance and boundary authority.
	 * @param WP_Filesystem_Direct $filesystem The actual current supported local filesystem.
	 * @param array                $result Current observed counts.
	 * @return array|WP_Error Current uploads or a nonreplayable review failure.
	 */
	private static function vwv_retention_collect( string $id, array $uploads, int $job, callable $guard, WP_Filesystem_Direct $filesystem, array &$result ) {
		$receipt    = $uploads['retired'][ $id ];
		$saved_file = isset( $receipt['file'] ) ? self::vwv_retention_saved( $id, $receipt ) : null;
		$expected   = self::vwv_retention_inventory( $id, $receipt['parts'] );
		if ( null === $expected || ( isset( $receipt['file'] ) && null === $saved_file ) ) {
			++$result['review'];
			return $uploads;
		}

		$next                           = $uploads;
		$next['retired'][ $id ]['work'] = array(
			'claim'   => bin2hex( random_bytes( 16 ) ),
			'job'     => $job,
			'removed' => 0,
		);
		$uploads                        = self::vwv_retention_save( $uploads, $next, $guard );
		if ( is_wp_error( $uploads ) ) {
			return $uploads;
		}
		foreach ( $receipt['parts'] as $index => $part ) {
			$path    = self::vwv_part_path( $id, $index, $part['claim'] );
			$state   = VWV_Admission::vwv_read();
			$current = is_wp_error( $state ) ? $state : self::vwv_state( $state );
			if ( is_wp_error( $current ) || ( $current['retired'][ $id ] ?? null ) !== $uploads['retired'][ $id ]
				|| self::vwv_retention_identity( $path, $part ) !== $expected[ basename( $path ) ]
				|| ( null !== $saved_file && ! self::vwv_retention_saved_current( $receipt['file'], $saved_file ) ) || ! $guard() ) {
				return self::vwv_error( 'retention_review' );
			}

			try {
				$deleted = $filesystem->delete( $path, false, 'f' );
			} catch ( Throwable $error ) {
				return self::vwv_error( 'retention_review' );
			}
			clearstatcache( true, $path );
			if ( ! $deleted || file_exists( $path ) || is_link( $path ) ) {
				return self::vwv_error( 'retention_review' );
			}
			$next = $uploads;
			++$next['retired'][ $id ]['work']['removed'];
			$uploads = self::vwv_retention_save( $uploads, $next, $guard );
			if ( is_wp_error( $uploads ) ) {
				return $uploads;
			}
			++$result['files'];
			$result['bytes'] += $part['size'];
		}
		$next = $uploads;
		unset( $next['retired'][ $id ] );
		return self::vwv_retention_save( $uploads, $next, $guard );
	}

	/**
	 * Reads a valid exact-owner session and rechecks cookie and current configuration.
	 *
	 * @since 1.0.0
	 * @param string $id Opaque identifier.
	 * @param string $secret Bound credential.
	 * @param bool   $native_only Whether explicit fresh verification skips only the old bot receipt.
	 * @return array|WP_Error Current valid session.
	 */
	private static function vwv_session( $id, $secret, bool $native_only = false ) {
		$context = self::vwv_context();
		$state   = VWV_Admission::vwv_read();
		$uploads = is_wp_error( $state ) ? $state : self::vwv_state( $state );
		if ( is_wp_error( $context ) || is_wp_error( $uploads ) || ! self::vwv_hex( $id, 32 ) || ! self::vwv_hex( $secret, 64 ) ) {
			return self::vwv_error( 'session' );
		}
		$expired = $uploads['expired'][ $id ] ?? null;
		if ( is_array( $expired ) && $expired['owner'] === $context['owner'] && hash_equals( $expired['binding'], $context['binding'] )
			&& $expired['config'] === $context['config'] && hash_equals( $expired['digest'], self::vwv_digest( $secret ) )
			&& $expired['retired_at'] > time() - DAY_IN_SECONDS ) {
			return new WP_Error( 'vwv_upload_expired', __( 'This unfinished upload expired. Submit the file again to start a new upload.', 'vaultweave' ) );
		}
		$entry = $uploads['sessions'][ $id ] ?? null;
		if ( ! is_array( $entry ) || $entry['owner'] !== $context['owner'] || ! hash_equals( $entry['digest'], self::vwv_digest( $secret ) ) || ! hash_equals( $entry['binding'], $context['binding'] ) || $entry['config'] !== $context['config'] || $entry['size'] > $context['maximum'] ) {
			return self::vwv_error( 'session' );
		}
		if ( ! $native_only ) {
			$observation = self::vwv_upload_observe( $state, $id, $entry );
			if ( $observation instanceof WP_Error ) {
				return $observation;
			}
			try {
				$current = self::vwv_upload_current( $state, $entry, $observation );
				if ( $current instanceof WP_Error ) {
					return $current;
				}
			} finally {
				self::vwv_bot_forget( $observation['scope'] );
			}
		}
		return $entry;
	}

	/**
	 * Validates the bounded namespace without coercing corrupt durable receipts.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission candidate.
	 * @return array|WP_Error Upload namespace.
	 */
	private static function vwv_state( array $state ) {
		$uploads = $state['uploads'] ?? array( 'sessions' => array() );
		if ( ! is_array( $uploads ) || ! self::vwv_bot_tree( $uploads ) || array_diff( array_keys( $uploads ), array( 'sessions', 'retired', 'expired' ) ) || ! is_array( $uploads['sessions'] ?? null ) || count( $uploads['sessions'] ) > 100 || strlen( wp_json_encode( $uploads ) ) > 1048576 ) {
			return self::vwv_error( 'state' );
		}
		foreach ( $uploads['sessions'] as $id => $entry ) {
			if ( is_array( $entry ) && array_diff( array_keys( $entry ), array( 'owner', 'binding', 'config', 'digest', 'name', 'size', 'mime', 'title', 'description', 'chunk', 'count', 'created', 'touched', 'status', 'parts', 'operation', 'sha256', 'file', 'version', 'bot' ) ) ) {
				return self::vwv_error( 'state' );
			}
			if ( ! self::vwv_hex( $id, 32 ) || ! is_array( $entry ) || ! is_int( $entry['owner'] ?? null ) || $entry['owner'] < 1 || ! self::vwv_hex( $entry['binding'] ?? null, 64 ) || ! self::vwv_hex( $entry['config'] ?? null, 64 ) || ! self::vwv_hex( $entry['digest'] ?? null, 64 ) || ! is_string( $entry['name'] ?? null ) || sanitize_file_name( $entry['name'] ) !== $entry['name'] || ! is_string( $entry['title'] ?? null ) || ! is_string( $entry['description'] ?? null ) || ! is_string( $entry['mime'] ?? null ) || ! is_int( $entry['size'] ?? null ) || $entry['size'] < 1 || $entry['size'] > 67108864 || ! is_int( $entry['chunk'] ?? null ) || $entry['chunk'] < 1 || $entry['chunk'] > 67108864 || ! is_int( $entry['count'] ?? null ) || $entry['count'] < 1 || $entry['count'] > 32 || (int) ceil( $entry['size'] / $entry['chunk'] ) !== $entry['count'] || ! in_array( $entry['status'] ?? null, array( 'receiving', 'assembling', 'publishing', 'complete' ), true ) || ! is_array( $entry['parts'] ?? null ) || count( $entry['parts'] ) > $entry['count'] || ! is_string( $entry['operation'] ?? null ) || ! is_string( $entry['sha256'] ?? null ) || ! is_int( $entry['file'] ?? null ) || ! is_string( $entry['version'] ?? null ) ) {
				return self::vwv_error( 'state' );
			}
			if ( ( 'complete' === $entry['status'] && ( $entry['file'] < 1 || ! self::vwv_hex( $entry['version'], 24 ) ) ) || ( 'complete' !== $entry['status'] && ( 0 !== $entry['file'] || '' !== $entry['version'] ) ) || '' === $entry['name'] || strlen( $entry['name'] ) > 160 || wp_basename( $entry['name'] ) !== $entry['name'] || str_contains( $entry['name'], '\\' ) || strlen( $entry['title'] ) > 160 || strlen( $entry['description'] ) > 16000 || ! preg_match( '#^[a-z0-9.+-]+/[a-z0-9.+-]+$#iD', $entry['mime'] ) || ! is_int( $entry['created'] ?? null ) || ! in_array( $entry['chunk'], array( 2097152, $entry['size'] ), true ) ) {
				return self::vwv_error( 'state' );
			}
			if ( array_key_exists( 'touched', $entry ) && ( ! is_int( $entry['touched'] ) || $entry['touched'] < max( 0, $entry['created'] ) ) ) {
				return self::vwv_error( 'state' );
			}
			if ( ( 'receiving' === $entry['status'] && '' !== $entry['operation'] ) || ( 'receiving' !== $entry['status'] && ! self::vwv_hex( $entry['operation'], 64 ) ) || ( in_array( $entry['status'], array( 'publishing', 'complete' ), true ) && ! self::vwv_hex( $entry['sha256'], 64 ) ) ) {
				return self::vwv_error( 'state' );
			}
			if ( ! mb_check_encoding( $entry['name'], 'UTF-8' ) || ! mb_check_encoding( $entry['title'], 'UTF-8' ) || ! mb_check_encoding( $entry['description'], 'UTF-8' ) ) {
				return self::vwv_error( 'state' );
			}
			if ( array_key_exists( 'bot', $entry ) && ! self::vwv_upload_receipt( $entry['bot'] ) ) {
				return self::vwv_error( 'state' );
			}
			foreach ( $entry['parts'] as $index => $part ) {
				if ( ! is_int( $index ) || $index < 0 || $index >= $entry['count'] || ! is_array( $part ) || ! in_array( $part['status'] ?? null, array( 'writing', 'complete' ), true ) || ! self::vwv_hex( $part['claim'] ?? null, 32 ) || ! self::vwv_hex( $part['sha256'] ?? null, 64 ) || ( $part['size'] ?? null ) !== min( $entry['chunk'], $entry['size'] - $index * $entry['chunk'] ) ) {
					return self::vwv_error( 'state' );
				}
			}
		}
		if ( ( array_key_exists( 'expired', $uploads ) && ! self::vwv_expired_state( $uploads ) )
			|| ( array_key_exists( 'retired', $uploads ) && ! self::vwv_retired_state( $uploads ) ) ) {
			return self::vwv_error( 'state' );
		}
		return $uploads;
	}

	/**
	 * Preserves the exact closed part inventory when an owner releases a complete session.
	 *
	 * @since 1.0.0
	 * @param array $entry Validated, owner-bound completed session.
	 * @param int   $now Current trusted server time.
	 * @return array|WP_Error Bounded native completion reference and part receipts, or an unproved inventory error.
	 */
	private static function vwv_retire_complete( array $entry, int $now ) {
		if ( count( $entry['parts'] ) !== $entry['count'] ) {
			return self::vwv_error( 'forget_inventory' );
		}
		if ( in_array( 'writing', array_column( $entry['parts'], 'status' ), true ) ) {
			return self::vwv_error( 'forget_inventory' );
		}
		return array(
			'owner'      => $entry['owner'],
			'operation'  => $entry['operation'],
			'name'       => $entry['name'],
			'mime'       => $entry['mime'],
			'size'       => $entry['size'],
			'sha256'     => $entry['sha256'],
			'file'       => $entry['file'],
			'version'    => $entry['version'],
			'parts'      => self::vwv_retirement_parts( $entry['parts'] ),
			'retired_at' => max( $now, $entry['touched'] ?? $entry['created'] ),
		);
	}

	/**
	 * Projects immutable part ownership without a browser secret or pathname.
	 *
	 * @since 1.0.0
	 * @param array $original Native completed parts.
	 * @return array Ordered exact part receipts.
	 */
	private static function vwv_retirement_parts( array $original ): array {
		$parts = array();
		foreach ( $original as $index => $part ) {
			$parts[ $index ] = array(
				'claim'  => $part['claim'],
				'size'   => $part['size'],
				'sha256' => $part['sha256'],
			);
		}
		ksort( $parts, SORT_NUMERIC );
		return $parts;
	}

	/**
	 * Validates optional one-time retirement work and immutable ownership receipts.
	 *
	 * @since 1.0.0
	 * @param array $uploads Current validated live upload namespace.
	 * @return bool Whether each retained row has the exact bounded ownership shape.
	 */
	private static function vwv_retired_state( array $uploads ): bool {
		$retired = $uploads['retired'];
		if ( ! is_array( $retired ) || count( $retired ) > 100 ) {
			return false;
		}
		foreach ( $retired as $id => $row ) {
			if ( ! self::vwv_hex( $id, 32 ) || isset( $uploads['sessions'][ $id ] ) || ! is_array( $row )
				|| ! is_int( $row['retired_at'] ?? null ) || $row['retired_at'] < 1 || ! is_array( $row['parts'] ?? null )
				|| ! $row['parts'] || count( $row['parts'] ) > 32 ) {
				return false;
			}
			$shape = array_keys( array_diff_key( $row, array( 'work' => true ) ) );
			if ( array_key_exists( 'work', $row ) && ( ! is_array( $row['work'] ) || array_keys( $row['work'] ) !== array( 'claim', 'job', 'removed' )
				|| ! self::vwv_hex( $row['work']['claim'], 32 ) || ! is_int( $row['work']['job'] ) || $row['work']['job'] < 1
				|| ! is_int( $row['work']['removed'] ) || $row['work']['removed'] < 0 || $row['work']['removed'] > count( $row['parts'] ) ) ) {
				return false;
			}

			$size = 0;
			$last = -1;
			foreach ( $row['parts'] as $index => $part ) {
				if ( ! is_int( $index ) || $index <= $last || $index > 31 || ! is_array( $part ) || array_keys( $part ) !== array( 'claim', 'size', 'sha256' )
					|| ! self::vwv_hex( $part['claim'], 32 ) || ! is_int( $part['size'] ) || $part['size'] < 1 || $part['size'] > 67108864 - $size
					|| ! self::vwv_hex( $part['sha256'], 64 ) ) {
					return false;
				}
				$last  = $index;
				$size += $part['size'];
			}
			if ( array( 'reason', 'parts', 'retired_at' ) === $shape && 'expired' === $row['reason'] ) {
				continue;
			}
			if ( array( 'owner', 'operation', 'name', 'mime', 'size', 'sha256', 'file', 'version', 'parts', 'retired_at' ) !== $shape
				|| ! self::vwv_retired_complete_valid( $row ) || ! array_is_list( $row['parts'] ) || $size !== $row['size']
				|| isset( $uploads['expired'][ $id ] ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Validates a retained immutable native completion reference.
	 *
	 * @since 1.0.0
	 * @param array $row Exact retained field shape.
	 * @return bool Whether the reference can identify a native file version.
	 */
	private static function vwv_retired_complete_valid( array $row ): bool {
		return is_int( $row['owner'] ) && $row['owner'] > 0 && self::vwv_hex( $row['operation'], 64 )
			&& is_string( $row['name'] ) && '' !== $row['name'] && strlen( $row['name'] ) <= 160 && mb_check_encoding( $row['name'], 'UTF-8' )
			&& sanitize_file_name( $row['name'] ) === $row['name'] && wp_basename( $row['name'] ) === $row['name'] && ! str_contains( $row['name'], '\\' )
			&& is_string( $row['mime'] ) && preg_match( '#^[a-z0-9.+-]+/[a-z0-9.+-]+$#iD', $row['mime'] )
			&& is_int( $row['size'] ) && self::vwv_hex( $row['sha256'], 64 ) && is_int( $row['file'] ) && $row['file'] > 0 && self::vwv_hex( $row['version'], 24 );
	}

	/**
	 * Validates bounded authenticated expiry notices for receiving uploads only.
	 *
	 * @since 1.0.0
	 * @param array $uploads Current validated live upload namespace.
	 * @return bool Whether the expired references are exact and safe.
	 */
	private static function vwv_expired_state( array $uploads ): bool {
		$expired = $uploads['expired'];
		if ( ! is_array( $expired ) || count( $expired ) > 100 ) {
			return false;
		}
		foreach ( $expired as $id => $row ) {
			if ( ! self::vwv_hex( $id, 32 ) || isset( $uploads['sessions'][ $id ] ) || ! is_array( $row )
				|| array_keys( $row ) !== array( 'owner', 'binding', 'config', 'digest', 'retired_at' )
				|| ! is_int( $row['owner'] ) || $row['owner'] < 1 || ! self::vwv_hex( $row['binding'], 64 ) || ! self::vwv_hex( $row['config'], 64 )
				|| ! self::vwv_hex( $row['digest'], 64 ) || ! is_int( $row['retired_at'] ) || $row['retired_at'] < 1 ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Preserves all other namespaces while enforcing this namespace's byte limit.
	 *
	 * @since 1.0.0
	 * @param array $state Exact current candidate.
	 * @param array $uploads Proposed bounded upload namespace.
	 * @return array|WP_Error Next shared state.
	 */
	private static function vwv_next( array $state, array $uploads ) {
		$encoded = wp_json_encode( $uploads );
		if ( ! is_string( $encoded ) || strlen( $encoded ) > 1048576 ) {
			return self::vwv_error( 'capacity' );
		}
		$state['uploads'] = $uploads;
		return $state;
	}

	/**
	 * Fences one exact upload transition without filesystem effects or timer takeover.
	 *
	 * @since 1.0.0
	 * @param string $id Session identifier.
	 * @param array  $before Exact validated previous session.
	 * @param array  $after Next session.
	 * @return array|WP_Error Exact committed session or transition error.
	 */
	private static function vwv_replace( $id, array $before, array $after ) {
		$context = self::vwv_context();
		if ( is_wp_error( $context ) || $context['owner'] !== $before['owner'] || $context['binding'] !== $before['binding'] || $context['config'] !== $before['config'] ) {
			return self::vwv_error( 'session' );
		}
		$state       = VWV_Admission::vwv_read();
		$uploads     = $state instanceof WP_Error ? $state : self::vwv_state( $state );
		$observation = $state instanceof WP_Error ? $state : self::vwv_upload_observe( $state, $id, $before );
		if ( $uploads instanceof WP_Error || $observation instanceof WP_Error || ( $uploads['sessions'][ $id ] ?? null ) !== $before ) {
			if ( is_array( $observation ) ) {
				self::vwv_bot_forget( $observation['scope'] );
			}
			return self::vwv_bot_error( 'changed' );
		}
		$after['touched'] = max( time(), $before['touched'] ?? $before['created'] );
		try {
			$result = VWV_Admission::vwv_change(
				static function ( $candidate ) use ( $id, $before, $after, $state, $uploads, $observation ) {
					if ( array_key_exists( 'uploads', $candidate ) !== array_key_exists( 'uploads', $state ) || ( $candidate['uploads'] ?? null ) !== ( $state['uploads'] ?? null ) ) {
						return self::vwv_bot_error( 'changed' );
					}
					$current = self::vwv_upload_current( $candidate, $before, $observation );
					if ( $current instanceof WP_Error ) {
						return $current;
					}
					$next                    = $uploads;
					$next['sessions'][ $id ] = $after;
					return self::vwv_upload_next( $candidate, $next );
				}
			);
			return is_wp_error( $result ) ? $result : $after;
		} finally {
			self::vwv_bot_forget( $observation['scope'] );
		}
	}

	/**
	 * Resolves a server-derived session directory only.
	 *
	 * @since 1.0.0
	 * @param string $id Already validated 32-hex identifier.
	 * @return string Internal directory, never a public URL.
	 */
	private static function vwv_directory( $id ) {
		return VWV_Vault::vwv_root() . '/incoming/uploads-' . $id;
	}

	/**
	 * Resolves the exact durable part claim path.
	 *
	 * @since 1.0.0
	 * @param string $id Validated session ID.
	 * @param int    $index Validated part index.
	 * @param string $claim Server-generated part claim.
	 * @return string Internal immutable part path.
	 */
	private static function vwv_part_path( $id, $index, $claim ) {
		return self::vwv_directory( $id ) . '/part-' . $index . '-' . $claim . '.bin';
	}

	/**
	 * Resolves the reserved publication identity using the actual original filename.
	 *
	 * @since 1.0.0
	 * @param string $id Validated session ID.
	 * @param array  $entry Exact reserved session.
	 * @return string Internal assembly source path retained by the native manifest.
	 */
	private static function vwv_source( $id, array $entry ) {
		return self::vwv_directory( $id ) . '/assembly-' . $entry['operation'] . '/' . $entry['name'];
	}

	/**
	 * Rejects missing, symbolic, junction-aliased or escaping filesystem paths.
	 *
	 * @since 1.0.0
	 * @param string $path Existing internal path.
	 * @return bool Exact native private containment.
	 */
	private static function vwv_contained( $path ) {
		$actual = realpath( $path );
		$root   = realpath( VWV_Vault::vwv_root() );
		if ( false === $actual || false === $root || is_link( $path ) || strtolower( wp_normalize_path( $actual ) ) !== strtolower( wp_normalize_path( $path ) ) || ! str_starts_with( strtolower( wp_normalize_path( $actual ) ), strtolower( trailingslashit( wp_normalize_path( $root ) ) ) ) ) {
			return false;
		}
		$cursor   = $path;
		$length   = strlen( $cursor );
		$boundary = strlen( $root );
		while ( $length > $boundary ) {
			if ( is_link( $cursor ) ) {
				return false;
			}
			$parent = dirname( $cursor );
			if ( $parent === $cursor ) {
				return false;
			}
			$cursor = $parent;
			$length = strlen( $cursor );
		}
		return true;
	}

	/**
	 * Verifies actual contained bytes without relying on a public-current accessor.
	 *
	 * @since 1.0.0
	 * @param string $path Internal existing file.
	 * @param int    $size Exact expected length.
	 * @param string $sha256 Exact expected hash.
	 * @return bool Current immutable byte proof.
	 */
	private static function vwv_bytes( $path, $size, $sha256 ) {
		if ( ! self::vwv_contained( $path ) || ! is_file( $path ) || filesize( $path ) !== $size ) {
			return false;
		}
		$hash = hash_file( 'sha256', $path );
		return is_string( $hash ) && hash_equals( $sha256, $hash );
	}

	/**
	 * Hashes a secret with the current native authentication salt.
	 *
	 * @since 1.0.0
	 * @param string $secret Exact opaque credential.
	 * @return string Fixed nonreversible digest.
	 */
	private static function vwv_digest( $secret ) {
		return hash_hmac( 'sha256', $secret, wp_salt( 'auth' ) );
	}

	/**
	 * Validates canonical hexadecimal identifiers without coercion.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate identifier.
	 * @param int   $length Exact length.
	 * @return bool Canonical identifier.
	 */
	private static function vwv_hex( $value, $length ) {
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{' . $length . '}$/D', $value );
	}

	/**
	 * Returns safe actionable failure text without private paths or credentials.
	 *
	 * @since 1.0.0
	 * @param string $code Stable diagnostic suffix.
	 * @return WP_Error Safe failure.
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_upload_' . $code, __( 'The private upload needs attention. Keep its session, check the file limits and retry only the missing parts. An uncertain publication requires review before another import.', 'vaultweave' ) );
	}

	/**
	 * Genuine request-local bot binding observations, never a permission cache.
	 *
	 * @var array<int,array>
	 */
	private static array $vwv_bot_scopes = array();

	/**
	 * Creates a fixed hook-free binding error.
	 *
	 * @since 1.0.0
	 * @param string $reason Nonsecret fixed reason.
	 * @return WP_Error Safe binding denial.
	 */
	private static function vwv_bot_error( string $reason ): WP_Error {
		$error                                       = new WP_Error();
		$error->errors[ 'vwv_bot_scope_' . $reason ] = array( '' );
		return $error;
	}

	/**
	 * Checks immutable native scalar trees without changing Admission limits.
	 *
	 * @since 1.0.0
	 * @param array $value Relevant native projection.
	 * @return bool Whether hashing cannot traverse mutable aliases or objects.
	 */
	private static function vwv_bot_tree( array $value ): bool {
		$stack = array( $value );
		while ( $stack ) {
			$row = array_pop( $stack );
			foreach ( array_keys( $row ) as $key ) {
				if ( null !== ReflectionReference::fromArrayElement( $row, $key ) ) {
					return false;
				}
				$item = $row[ $key ];
				if ( is_array( $item ) ) {
					$stack[] = $item;
				} elseif ( ! is_null( $item ) && ! is_bool( $item ) && ! is_int( $item ) && ! is_string( $item ) && ! ( is_float( $item ) && is_finite( $item ) ) ) {
					return false;
				}
			}
		}
		return true;
	}

	/**
	 * Pins only existing relevant authority namespaces, without reading storage.
	 *
	 * @since 1.0.0
	 * @param array $state Supplied actual Admission state.
	 * @return array|WP_Error Exact presence/value observations.
	 */
	private static function vwv_bot_pins( array $state ): array|WP_Error {
		$values = array();
		foreach ( array( 'policies', 'grants', 'workflows', 'entitlements', 'commerce', 'paypal', 'payment_credentials', 'gate_configuration', 'uploads' ) as $key ) {
			$present = array_key_exists( $key, $state );
			if ( $present && null !== ReflectionReference::fromArrayElement( $state, $key ) ) {
				return self::vwv_bot_error( 'state' );
			}
			$values[ $key ] = array( $present, $present ? $state[ $key ] : null );
		}
		return self::vwv_bot_tree( $values ) ? $values : self::vwv_bot_error( 'state' );
	}

	/**
	 * Observes exact native cookies without invoking native identity callbacks.
	 *
	 * @since 1.0.0
	 * @param int $file Optional existing per-file guest continuity cookie.
	 * @return array|WP_Error Current raw private observations.
	 */
	private static function vwv_bot_cookies( int $file ): array|WP_Error {
		$cookies = $_COOKIE;
		if ( ! is_array( $cookies ) ) {
			return self::vwv_bot_error( 'cookie' );
		}
		$keys = defined( 'LOGGED_IN_COOKIE' ) ? array( LOGGED_IN_COOKIE ) : array();
		if ( $file > 0 ) {
			$keys[] = 'vwv_package_' . $file;
		}
		$result = array();
		foreach ( $keys as $key ) {
			$present = array_key_exists( $key, $cookies );
			$value   = $present ? $cookies[ $key ] : null;
			if ( $present && ( null !== ReflectionReference::fromArrayElement( $cookies, $key ) || ! is_string( $value ) || 8192 < strlen( $value ) ) ) {
				return self::vwv_bot_error( 'cookie' );
			}
			$result[ $key ] = array( $present, $value );
		}
		return $result;
	}

	/**
	 * Captures actual request identity before any original native validation.
	 *
	 * This is outside-only preparation, not a permission or session issuer.
	 *
	 * @since 1.0.0
	 * @return array Exact request identity, including raw private native observations.
	 */
	private static function vwv_bot_native(): array {
		$user = wp_get_current_user();
		return array(
			'user'        => $user,
			'actor'       => get_current_user_id(),
			'session'     => wp_get_session_token(),
			'data_object' => $user instanceof WP_User && is_object( $user->data ) ? $user->data : null,
			'data'        => $user instanceof WP_User && is_object( $user->data ) ? get_object_vars( $user->data ) : null,
			'roles'       => $user instanceof WP_User ? $user->roles : null,
			'cookies'     => self::vwv_bot_cookies( 0 ),
		);
	}

	/**
	 * Retains an actual outside observation under an unforgeable object.
	 *
	 * @since 1.0.0
	 * @param array  $opening Exact native identity captured before original validation.
	 * @param array  $state Actual outside native state.
	 * @param string $surface Native surface.
	 * @param array  $source Current verified source projection, never a path DTO.
	 * @param array  $selection Exact server-validated operation selection.
	 * @param array  $files Unique current file IDs.
	 * @param int    $file Primary file or genuine non-file zero.
	 * @param string $guest Verified native continuity, never account authority.
	 * @param int    $deadline Existing native deadline or zero.
	 * @return object|WP_Error Genuine bounded request-local scope.
	 */
	private static function vwv_bot_keep( array $opening, array $state, string $surface, array $source, array $selection, array $files, int $file, string $guest = '', int $deadline = 0 ): object {
		$user    = wp_get_current_user();
		$actor   = get_current_user_id();
		$session = wp_get_session_token();
		$cookies = self::vwv_bot_cookies( $file );
		$pins    = self::vwv_bot_pins( $state );
		if ( self::vwv_bot_native() !== $opening || 16 <= count( self::$vwv_bot_scopes ) || ! $user instanceof WP_User || ! is_object( $user->data ) || ! is_array( $user->roles ) || ( $GLOBALS['current_user'] ?? null ) !== $user || $user->ID !== $actor || ! is_string( $session ) || ( $actor > 0 ? '' === $session || '' !== $guest : 32 > strlen( $guest ) || 512 < strlen( $guest ) ) || $cookies instanceof WP_Error || $pins instanceof WP_Error || ! self::vwv_bot_tree( array( $source, $selection, $user->roles, get_object_vars( $user->data ) ) ) ) {
			return self::vwv_bot_error( 'native' );
		}
		$expires = $deadline > 0 ? min( time() + 60, $deadline ) : time() + 60;
		if ( $expires <= time() ) {
			return self::vwv_bot_error( 'expired' );
		}
		$subject = hash_hmac( 'sha256', maybe_serialize( array( $actor, $session, $guest, $surface, $file ) ), wp_salt( 'nonce' ) );
		$object  = new stdClass();
		self::$vwv_bot_scopes[ spl_object_id( $object ) ] = array(
			'object'      => $object,
			'user'        => $user,
			'actor'       => $actor,
			'data_object' => $user->data,
			'data'        => get_object_vars( $user->data ),
			'roles'       => $user->roles,
			'cookies'     => $cookies,
			'pins'        => $pins,
			'expires'     => $expires,
			'dto'         => array(
				'surface' => $surface,
				'action'  => 'upload' === $surface ? 'intake' : $surface,
				'subject' => $subject,
				'binding' => array(
					'scope'     => hash( 'sha256', maybe_serialize( array( $surface, $subject, $file, $files ) ) ),
					'source'    => hash( 'sha256', maybe_serialize( $source ) ),
					'selection' => hash( 'sha256', maybe_serialize( array( $selection, $pins['gate_configuration'] ) ) ),
				),
				'guest'   => $guest,
				'files'   => $files,
				'file'    => $file,
			),
		);
		return $object;
	}

	/**
	 * Validates native binding only; the consumer retains all permission checks.
	 *
	 * @since 1.0.0
	 * @param array  $state Supplied current Admission candidate.
	 * @param object $native_scope Exact issuer-owned request-local object.
	 * @return array|WP_Error Internal pathless binding or safe denial.
	 */
	public static function vwv_bot_candidate( array $state, object $native_scope ): array|WP_Error {
		$row = self::$vwv_bot_scopes[ spl_object_id( $native_scope ) ] ?? null;
		if ( ! is_array( $row ) || $row['object'] !== $native_scope || time() >= $row['expires'] || ( $GLOBALS['current_user'] ?? null ) !== $row['user'] || $row['user']->ID !== $row['actor'] || $row['user']->data !== $row['data_object'] || ! is_object( $row['user']->data ) || get_object_vars( $row['user']->data ) !== $row['data'] || $row['user']->roles !== $row['roles'] || self::vwv_bot_cookies( $row['dto']['file'] ) !== $row['cookies'] || self::vwv_bot_pins( $state ) !== $row['pins'] ) {
			return self::vwv_bot_error( 'changed' );
		}
		return $row['dto'];
	}

	/**
	 * Releases only the exact issuer-owned request-local scope.
	 *
	 * @since 1.0.0
	 * @param object $native_scope Previously prepared genuine object.
	 */
	public static function vwv_bot_forget( object $native_scope ): void {
		$id = spl_object_id( $native_scope );
		if ( isset( self::$vwv_bot_scopes[ $id ] ) && self::$vwv_bot_scopes[ $id ]['object'] === $native_scope ) {
			unset( self::$vwv_bot_scopes[ $id ] );
		}
	}

	/**
	 * Prepares the actual native frontend upload operation without staging bytes.
	 *
	 * @since 1.0.0
	 * @param string $phase Native start, single, part, finish, reconcile or replace.
	 * @param array  $native_input Exact native input and upload containers.
	 * @return object|WP_Error Binding or genuine missing receipt prerequisite.
	 */
	public static function vwv_bot_scope( string $phase, array $native_input ): object {
		$opening = self::vwv_bot_native();
		if ( ! in_array( $phase, array( 'start', 'single', 'part', 'finish', 'reconcile', 'replace', 'replace_begin', 'renew' ), true ) || array_keys( $native_input ) !== array( 'input', 'upload' ) || ! is_array( $native_input['input'] ) || ! is_array( $native_input['upload'] ) || ! self::vwv_bot_tree( $native_input ) || ( ! isset( $_SERVER['REQUEST_METHOD'] ) || ! is_string( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) ) {
			return self::vwv_bot_error( 'input' );
		}
		$input     = $native_input['input'];
		$id        = $input['vwv_id'] ?? 0;
		$operation = in_array( $phase, array( 'replace', 'replace_begin' ), true ) ? 'replace' : 'upload';
		if ( is_string( $id ) && preg_match( '/^[0-9]{1,15}$/D', $id ) ) {
			$id = (int) $id;
		}
		if ( ! is_int( $id ) || $id < 0 || ( ! in_array( $phase, array( 'replace', 'replace_begin' ), true ) && 0 !== $id ) || ! is_string( $input['_vwv_nonce'] ?? null ) || ! wp_verify_nonce( $input['_vwv_nonce'], 'vwv_frontend_' . $operation . '_' . $id ) ) {
			return self::vwv_bot_error( 'nonce' );
		}
		$context = self::vwv_context();
		$state   = VWV_Admission::vwv_read();
		if ( $context instanceof WP_Error || $state instanceof WP_Error ) {
			return self::vwv_bot_error( 'permission' );
		}
		if ( 'renew' === $phase ) {
			$session = $input['vwv_session'] ?? '';
			$secret  = $input['vwv_secret'] ?? '';
			$entry   = self::vwv_session( $session, $secret, true );
			if ( $entry instanceof WP_Error ) {
				return $entry;
			}
			$kind = self::vwv_upload_kind( $session, $entry );
			return $kind instanceof WP_Error ? $kind : self::vwv_upload_scope( $state, $context, $entry, $kind['whole'], $kind['content'] );
		}
		if ( in_array( $phase, array( 'part', 'finish', 'reconcile' ), true ) ) {
			$session = $input['vwv_session'] ?? '';
			$secret  = $input['vwv_secret'] ?? '';
			$entry   = self::vwv_session( $session, $secret );
			if ( $entry instanceof WP_Error ) {
				return self::vwv_bot_error( 'session' );
			}

			return self::vwv_bot_keep(
				$opening,
				$state,
				'upload',
				array( $context, $entry ),
				array(
					'phase'   => $phase,
					'session' => $session,
				),
				array(),
				0
			);
		}
		$title       = $input['vwv_title'] ?? '';
		$description = $input['vwv_description'] ?? '';
		$name        = $input['vwv_name'] ?? '';
		$size        = $input['vwv_size'] ?? 0;
		$record      = array();
		if ( ! in_array( $phase, array( 'start', 'replace_begin' ), true ) ) {
			$upload = $native_input['upload'];
			if ( ! is_string( $upload['tmp_name'] ?? null ) || ! is_string( $upload['name'] ?? null ) || ! is_int( $upload['size'] ?? null ) || UPLOAD_ERR_OK !== ( $upload['error'] ?? null ) || ! is_uploaded_file( $upload['tmp_name'] ) || filesize( $upload['tmp_name'] ) !== $upload['size'] ) {
				return self::vwv_bot_error( 'native_upload_unavailable' );
			}
			$name = $upload['name'];
			$size = $upload['size'];
		}
		if ( is_string( $size ) && preg_match( '/^[1-9][0-9]{0,8}$/D', $size ) ) {
			$size = (int) $size;
		}
		if ( ! is_string( $name ) || '' === $name || strlen( $name ) > 160 || sanitize_file_name( $name ) !== $name || wp_basename( $name ) !== $name || str_contains( $name, '\\' ) || ! is_int( $size ) || $size < 1 || $size > $context['maximum'] || ! is_string( $title ) || strlen( $title ) > 160 || sanitize_text_field( $title ) !== $title || ! is_string( $description ) || strlen( $description ) > 16000 || ! mb_check_encoding( $name . $title . $description, 'UTF-8' ) ) {
			return self::vwv_bot_error( 'metadata' );
		}
		$extension = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
		$type      = wp_check_filetype( $name );
		if ( ! in_array( $extension, $context['extensions'], true ) || in_array( $extension, array( 'php', 'phtml', 'phar', 'cgi', 'exe', 'bat', 'cmd', 'ps1' ), true ) || empty( $type['type'] ) ) {
			return self::vwv_bot_error( 'type' );
		}
		if ( in_array( $phase, array( 'replace', 'replace_begin' ), true ) ) {
			$record = VWV_Store::vwv_record( $id );
			if ( $record instanceof WP_Error || $id < 1 || $record['owner'] !== $context['owner'] || ! current_user_can( 'manage_own_vwv' ) || ( $input['vwv_expected'] ?? null ) !== ( $record['current'] ?? null ) || ! is_callable( array( 'VWV_Documents', 'vwv_can_replace' ) ) || VWV_Documents::vwv_can_replace( $id ) instanceof WP_Error ) {
				return self::vwv_bot_error( 'replacement' );
			}
		}
		$digest = in_array( $phase, array( 'start', 'replace_begin' ), true ) ? '' : hash_file( 'sha256', $native_input['upload']['tmp_name'] );
		if ( ! is_string( $digest ) ) {
			return self::vwv_bot_error( 'source' );
		}
		$metadata = array(
			'name'        => $name,
			'size'        => $size,
			'title'       => '' === trim( $title ) ? $name : $title,
			'description' => wp_kses_post( $description ),
		);
		return self::vwv_bot_keep(
			$opening,
			$state,
			'upload',
			array( $context, $metadata, $digest, $record ),
			array(
				'phase'    => 'replace_begin' === $phase ? 'replace' : $phase,
				'file'     => $id,
				'expected' => $record['current'] ?? '',
			),
			$id > 0 ? array( $id ) : array(),
			$id
		);
	}
	/**
	 * Selects the actual current upload gate outside a metadata transaction.
	 *
	 * @since 1.0.0
	 * @param array $state Fresh native state.
	 * @return string|WP_Error Current provider or genuinely disabled selection.
	 */
	private static function vwv_upload_provider( array $state ): string|WP_Error {
		if ( ! class_exists( 'VWV_Gate_Configuration' ) ) {
			return array_key_exists( 'gate_configuration', $state ) ? self::vwv_bot_error( 'setup_required' ) : 'none';
		}
		$prepared = VWV_Gate_Configuration::vwv_prepare( $state );
		if ( $prepared instanceof WP_Error ) {
			return $prepared;
		}
		try {
			$current = VWV_Gate_Configuration::vwv_candidate( $state, $prepared['handle'] );
			return $current instanceof WP_Error ? $current : $current['selection']['surfaces']['upload'];
		} finally {
			VWV_Gate_Configuration::vwv_forget( $prepared['handle'] );
		}
	}

	/**
	 * Binds only the immutable original upload tuple to its native bot receipt.
	 *
	 * @since 1.0.0
	 * @param string $id Actual existing session identifier.
	 * @param array  $entry Validated native session.
	 * @param bool   $whole Server-derived whole-file mode.
	 * @param string $content Actual original whole-file digest or empty multipart value.
	 * @return string Immutable tuple digest, never a browser credential.
	 */
	private static function vwv_upload_digest( string $id, array $entry, bool $whole, string $content ): string {
		$tuple = array( $id );
		foreach ( array( 'owner', 'binding', 'config', 'digest', 'name', 'size', 'mime', 'title', 'description', 'chunk', 'count', 'created' ) as $key ) {
			$tuple[] = $entry[ $key ];
		}
		$tuple[] = $whole;
		$tuple[] = $content;
		return hash( 'sha256', maybe_serialize( $tuple ) );
	}

	/**
	 * Validates the optional receipt shape without invoking native filters.
	 *
	 * @since 1.0.0
	 * @param mixed $receipt Persisted private receipt.
	 * @return bool Exact bounded typed receipt.
	 */
	private static function vwv_upload_receipt( mixed $receipt ): bool {
		$keys = array( 'schema', 'challenge', 'provider', 'actor', 'session', 'subject', 'config', 'created', 'expires', 'gate', 'binding', 'upload', 'whole', 'content' );
		if ( ! is_array( $receipt ) || array_keys( $receipt ) !== $keys || ! self::vwv_bot_tree( $receipt ) || 1 !== $receipt['schema'] || ! in_array( $receipt['provider'], array( 'turnstile', 'recaptcha' ), true ) || ! is_int( $receipt['actor'] ) || 1 > $receipt['actor'] || ! is_int( $receipt['created'] ) || ! is_int( $receipt['expires'] ) || ! is_bool( $receipt['whole'] ) || ! is_string( $receipt['content'] ) || ( $receipt['whole'] ? ! self::vwv_hex( $receipt['content'], 64 ) : '' !== $receipt['content'] ) || ! is_array( $receipt['binding'] ) || array_keys( $receipt['binding'] ) !== array( 'scope', 'source', 'selection' ) ) {
			return false;
		}
		foreach ( array( 'challenge', 'session', 'subject', 'config', 'gate', 'upload' ) as $key ) {
			if ( ! self::vwv_hex( $receipt[ $key ], 64 ) ) {
				return false;
			}
		}
		foreach ( $receipt['binding'] as $value ) {
			if ( ! self::vwv_hex( $value, 64 ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Reuses the original native scope factory with normalized original metadata.
	 *
	 * @since 1.0.0
	 * @param array  $state Fresh current state.
	 * @param array  $context Actual authorized native upload context.
	 * @param array  $entry Original native session or normalized new entry.
	 * @param bool   $whole Genuine original whole-file mode.
	 * @param string $content Real original native source digest.
	 * @return object|WP_Error Original operation binding, never source permission.
	 */
	private static function vwv_upload_scope( array $state, array $context, array $entry, bool $whole, string $content ): object {
		$metadata = array(
			'name'        => $entry['name'],
			'size'        => $entry['size'],
			'title'       => $entry['title'],
			'description' => $entry['description'],
		);
		return self::vwv_bot_keep(
			self::vwv_bot_native(),
			$state,
			'upload',
			array( $context, $metadata, $content, array() ),
			array(
				'phase'    => $whole ? 'single' : 'start',
				'file'     => 0,
				'expected' => '',
			),
			array(),
			0
		);
	}

	/**
	 * Observes native identity and current selection outside the retry callback.
	 *
	 * @since 1.0.0
	 * @param array  $state Already validated current native namespace.
	 * @param string $id Existing native session.
	 * @param array  $entry Actual session row.
	 * @return array|WP_Error Native receipt observation, not a cached allow decision.
	 */
	private static function vwv_upload_observe( array $state, string $id, array $entry ): array|WP_Error {
		$context  = self::vwv_context();
		$provider = self::vwv_upload_provider( $state );
		if ( $context instanceof WP_Error || $provider instanceof WP_Error || $context['owner'] !== $entry['owner'] || $context['binding'] !== $entry['binding'] || $context['config'] !== $entry['config'] ) {
			return self::vwv_bot_error( 'session' );
		}
		$receipt = $entry['bot'] ?? null;
		$whole   = is_array( $receipt ) && true === ( $receipt['whole'] ?? null );
		$content = is_array( $receipt ) && is_string( $receipt['content'] ?? null ) ? $receipt['content'] : '';
		$scope   = self::vwv_upload_scope( $state, $context, $entry, $whole, $content );
		if ( $scope instanceof WP_Error ) {
			return $scope;
		}
		return array(
			'scope'    => $scope,
			'provider' => $provider,
			'session'  => hash_hmac( 'sha256', $entry['owner'] . ':' . wp_get_session_token(), wp_salt( 'auth' ) ),
			'id'       => $id,
		);
	}

	/**
	 * Checks current candidate receipt and native observations without callbacks.
	 *
	 * @since 1.0.0
	 * @param array $state Exact current candidate.
	 * @param array $entry Validated existing session.
	 * @param array $observation Genuine outside observation.
	 * @return true|WP_Error Current original receipt or explicit verification requirement.
	 */
	private static function vwv_upload_current( array $state, array $entry, array $observation ): true|WP_Error {
		$dto = self::vwv_bot_candidate( $state, $observation['scope'] );
		if ( $dto instanceof WP_Error ) {
			return $dto;
		}
		if ( 'none' === $observation['provider'] ) {
			return true;
		}
		$receipt = $entry['bot'] ?? null;
		if ( ! self::vwv_upload_receipt( $receipt ) || $receipt['actor'] !== $entry['owner'] || $receipt['session'] !== $observation['session'] || $receipt['subject'] !== $dto['subject'] || $receipt['provider'] !== $observation['provider'] || $receipt['binding'] !== $dto['binding'] || hash( 'sha256', maybe_serialize( array( array_key_exists( 'gate_configuration', $state ), $state['gate_configuration'] ?? null ) ) ) !== $receipt['gate'] || self::vwv_upload_digest( $observation['id'], $entry, $receipt['whole'], $receipt['content'] ) !== $receipt['upload'] ) {
			return self::vwv_bot_error( 'verification_required' );
		}
		$expected = array();
		foreach ( array( 'challenge', 'actor', 'session', 'provider', 'subject', 'config', 'created', 'expires' ) as $key ) {
			$expected[ $key ] = $receipt[ $key ];
		}
		$current = VWV_Bots::vwv_consumed_receipt_state( $state, $expected );
		return $current instanceof WP_Error ? self::vwv_bot_error( 'verification_required' ) : true;
	}

	/**
	 * Adds exact immutable entry identity to genuinely consumed native evidence.
	 *
	 * @since 1.0.0
	 * @param string $id Actual server-generated upload session.
	 * @param array  $entry Original entry.
	 * @param array  $evidence Genuine Runtime consumed-row projection.
	 * @param bool   $whole Actual native upload mode.
	 * @param string $content Actual native source digest.
	 * @return array Exact private receipt.
	 */
	private static function vwv_upload_bind( string $id, array $entry, array $evidence, bool $whole, string $content ): array {
		return array_merge(
			array( 'schema' => 1 ),
			$evidence,
			array(
				'upload'  => self::vwv_upload_digest( $id, $entry, $whole, $content ),
				'whole'   => $whole,
				'content' => $content,
			)
		);
	}

	/**
	 * Creates only a challenge scope after the actual existing POST authorization.
	 *
	 * @since 1.0.0
	 * @param string $operation Actual start, single, replace or renew operation.
	 * @param array  $native_input Existing typed native input/upload containers.
	 * @return object|WP_Error Genuine scope, never a fabricated uploaded byte receipt.
	 */
	public static function vwv_bot_begin_scope( string $operation, array $native_input ): object {
		return self::vwv_bot_scope( 'single' === $operation ? 'start' : ( 'replace' === $operation ? 'replace_begin' : $operation ), $native_input );
	}

	/**
	 * Replaces only spent evidence after fresh verification of the same upload.
	 *
	 * @since 1.0.0
	 * @param string $id Actual retained upload identifier.
	 * @param string $secret Exact original upload secret.
	 * @param string $gate_handle Genuine newly prepared verification.
	 * @return array|WP_Error Current safe progress or denied fresh verification.
	 */
	public static function vwv_reverify( string $id, string $secret, string $gate_handle ): array|WP_Error {
		$entry = self::vwv_session( $id, $secret, true );
		if ( $entry instanceof WP_Error && 'vwv_upload_expired' === $entry->get_error_code() ) {
			return $entry;
		}
		$state   = VWV_Admission::vwv_read();
		$context = self::vwv_context();
		if ( $entry instanceof WP_Error || $state instanceof WP_Error || $context instanceof WP_Error ) {
			return self::vwv_bot_error( 'session' );
		}
		$receipt = self::vwv_upload_kind( $id, $entry );
		if ( $receipt instanceof WP_Error ) {
			return $receipt;
		}
		$scope   = self::vwv_upload_scope( $state, $context, $entry, $receipt['whole'], $receipt['content'] );
		$uploads = self::vwv_state( $state );
		if ( $scope instanceof WP_Error || $uploads instanceof WP_Error || ( $uploads['sessions'][ $id ] ?? null ) !== $entry ) {
			if ( ! $scope instanceof WP_Error ) {
				self::vwv_bot_forget( $scope );
			}
			return self::vwv_bot_error( 'changed' );
		}
		$now = time();
		try {
			$result = VWV_Admission::vwv_change(
				static function ( $candidate ) use ( $id, $entry, $scope, $gate_handle, $state, $uploads, $receipt, $now ) {
					if ( array_key_exists( 'uploads', $candidate ) !== array_key_exists( 'uploads', $state ) || ( $candidate['uploads'] ?? null ) !== ( $state['uploads'] ?? null ) ) {
						return self::vwv_bot_error( 'changed' );
					}
					$consumed = VWV_Gate_Runtime::vwv_upload_consume_state( $candidate, $gate_handle, $scope );
					if ( $consumed instanceof WP_Error ) {
						return $consumed;
					}
					$next                               = $uploads;
					$next['sessions'][ $id ]['bot']     = self::vwv_upload_bind( $id, $entry, $consumed['evidence'], $receipt['whole'], $receipt['content'] );
					$next['sessions'][ $id ]['touched'] = max( $now, $entry['touched'] ?? $entry['created'] );
					return self::vwv_upload_next( $consumed['state'], $next );
				}
			);
			return $result instanceof WP_Error ? $result : self::vwv_status( $id, $secret );
		} finally {
			self::vwv_bot_forget( $scope );
		}
	}

	/**
	 * Applies the original namespace bound without hookful failure paths.
	 *
	 * @since 1.0.0
	 * @param array $state Current native candidate.
	 * @param array $uploads Proposed scalar upload namespace.
	 * @return array|WP_Error Bounded state or hook-free failure.
	 */
	private static function vwv_upload_next( array $state, array $uploads ): array|WP_Error {
		$encoded = wp_json_encode( $uploads );
		if ( ! is_string( $encoded ) || 1048576 < strlen( $encoded ) ) {
			return self::vwv_bot_error( 'capacity' );
		}
		$state['uploads'] = $uploads;
		return $state;
	}

	/**
	 * Derives original upload mode from native receipts without trusting browser flags.
	 *
	 * @since 1.0.0
	 * @param string $id Existing upload session.
	 * @param array  $entry Validated existing row.
	 * @return array|WP_Error Original native mode and source digest.
	 */
	private static function vwv_upload_kind( string $id, array $entry ): array|WP_Error {
		if ( isset( $entry['bot'] ) ) {
			return array(
				'whole'   => $entry['bot']['whole'],
				'content' => $entry['bot']['content'],
			);
		}
		if ( 2097152 === $entry['chunk'] ) {
			return array(
				'whole'   => false,
				'content' => '',
			);
		}
		$part = $entry['parts'][0] ?? null;
		if ( ! is_array( $part ) || 'complete' !== $part['status'] || ! self::vwv_bytes( self::vwv_part_path( $id, 0, $part['claim'] ), $entry['size'], $part['sha256'] ) ) {
			return self::vwv_bot_error( 'native_source_unavailable' );
		}
		return array(
			'whole'   => true,
			'content' => $part['sha256'],
		);
	}
}
