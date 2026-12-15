<?php
/**
 * Native remote operation composition without ambient user replacement.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/** Connect existing remote jobs, source publication and logical byte readers. */
final class VWV_Remote_Host {

	/**
	 * Opaque proofs valid only during one synchronous reader callback.
	 *
	 * @var array<int,array>
	 */
	private static $vwv_readers = array();

	/**
	 * Install the existing Runtime callbacks. Main registers Source Host separately.
	 *
	 * @return true|WP_Error Registration result.
	 */
	public static function vwv_register() {
		$result = VWV_Remote_Runtime::vwv_set_bridges(
			array(
				'authorize' => array( self::class, 'vwv_authorize' ),
				'workspace' => array( self::class, 'vwv_workspace' ),
				'reader'    => array( self::class, 'vwv_reader' ),
				'boundary'  => array( self::class, 'vwv_boundary' ),
				'reconcile' => array( self::class, 'vwv_reconcile' ),
				'retire'    => array( self::class, 'vwv_retire' ),
			)
		);
		return is_wp_error( $result ) ? $result : VWV_Remote_Runtime::vwv_register();
	}

	/**
	 * Authorize actual native queue, notification or claimed-job facts.
	 *
	 * @param array $operation Immutable current operation or new native candidate.
	 * @param array $facts Native caller facts, never a request parameter.
	 * @return array|WP_Error Current authority without credential material.
	 */
	public static function vwv_authorize( array $operation, array $facts ) {
		$authority = self::vwv_operation_authority( $operation, $facts );
		if ( is_wp_error( $authority ) ) {
			return $authority;
		}
		if ( 'mirror' === $operation['command'] && isset( $facts['type'] ) ) {
			$boundary = self::vwv_workspace( $operation, $facts );
			if ( is_wp_error( $boundary ) ) {
				return $boundary;
			}
		}
		return $authority;
	}

	/**
	 * Validate operation authority without recursively constructing its workspace.
	 *
	 * @since 1.0.0
	 * @param array $operation Immutable current operation or new native candidate.
	 * @param array $facts Native caller facts, never a request parameter.
	 * @return array|WP_Error Current authority without credential material.
	 */
	private static function vwv_operation_authority( array $operation, array $facts ) {
		$connection = self::vwv_connection( $operation );
		if ( is_wp_error( $connection ) ) {
			return $connection;
		}
		$subject = $connection['subject'];
		$state   = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$notification = $facts['notification'] ?? null;
		if ( is_array( $notification ) ) {
			if ( 0 !== ( $operation['actor'] ?? null ) || 'changes' !== ( $operation['command'] ?? null ) || ( $notification['provider'] ?? null ) !== $operation['provider'] || ( $notification['binding'] ?? null ) !== $operation['binding'] || ( $notification['receipt'] ?? null ) !== ( $operation['notification'] ?? null ) || ! self::vwv_hex( $notification['receipt'] ?? null ) || ! is_int( $connection['seen'][ $notification['receipt'] ] ?? null ) ) {
				return self::vwv_error( 'notification' );
			}
		} elseif ( array( 'actor', 'job' ) === array_keys( $facts ) && null === $facts['job'] ) {
			if ( get_current_user_id() !== $subject || $facts['actor'] !== $subject || ( $operation['actor'] ?? null ) !== $subject || '' === wp_get_session_token() || ! current_user_can( 'manage_vwv' ) || isset( $state['remote_runtime']['operations'][ $operation['id'] ] ) || 0 !== ( $operation['job'] ?? null ) || '' !== ( $operation['effect'] ?? null ) ) {
				return self::vwv_error( 'actor' );
			}
		} else {
			$active = self::vwv_active( $operation, $facts, true );
			if ( is_wp_error( $active ) ) {
				return $active;
			}
		}
		if ( ! in_array( $operation['command'] ?? null, array( 'import', 'mirror', 'changes', 'remote_delete', 'watch', 'watch_renew', 'watch_stop', 'invalidate' ), true ) ) {
			return self::vwv_error( 'composition_required' );
		}
		if ( in_array( $operation['command'], array( 'watch', 'watch_renew', 'watch_stop' ), true ) ) {
			$target = $operation['target'] ?? array();
			if ( ! in_array( $operation['provider'], array( 'drive', 'onedrive' ), true ) || ! is_array( $target ) || array_diff( array_keys( $target ), array( 'watch_ticket' ) ) || ( isset( $target['watch_ticket'] ) && ( 'watch_stop' !== $operation['command'] || ! is_string( $target['watch_ticket'] ) || ! preg_match( '/^[a-f0-9]{32}$/D', $target['watch_ticket'] ) ) ) ) {
				return self::vwv_error( 'watch_target' );
			}
		}
		if ( 'invalidate' === $operation['command'] ) {
			return self::vwv_invalidation_authority( $operation, $facts, $state, $subject );
		}
		$file   = $operation['target']['file'] ?? 0;
		$owner  = $subject;
		$policy = VWV_Policy::vwv_defaults();
		$input  = array();
		if ( ! is_int( $file ) || 0 > $file ) {
			return self::vwv_error( 'target' );
		}
		if ( 0 < $file ) {
			if ( 'import' === $operation['command'] && 'import' === ( $operation['phase'] ?? null ) && isset( $operation['progress']['batch'], $operation['target']['expected_current'], $operation['target']['expected_manifest_sha256'] ) ) {
				wp_cache_delete( $file, 'post_meta' );
				wp_cache_delete( $file, 'posts' );
			}
			$record = VWV_Store::vwv_record( $file );
			if ( is_wp_error( $record ) || 'protected' !== ( $record['status'] ?? null ) || ! is_int( $record['owner'] ?? null ) || ! get_userdata( $record['owner'] ) ) {
				return self::vwv_error( 'target' );
			}
			if ( isset( $operation['target']['expected_current'], $operation['target']['expected_manifest_sha256'] ) && ( $record['current'] !== $operation['target']['expected_current'] || hash( 'sha256', wp_json_encode( $record ) ) !== $operation['target']['expected_manifest_sha256'] ) && ! VWV_Source_Runtime::vwv_append_target( $operation, $facts, $record, $state ) ) {
				return self::vwv_error( 'target_changed' );
			}
			$owner  = $record['owner'];
			$policy = $state['policies'][ $file ] ?? $policy;
		}
		if ( in_array( $operation['command'], array( 'mirror', 'remote_delete' ), true ) ) {
			$storage = in_array( $operation['provider'], array( 's3', 'r2', 'wasabi', 'digitalocean' ), true );
			$cloud   = in_array( $operation['provider'], array( 'drive', 'dropbox', 'onedrive' ), true );
			$intent  = $operation['target']['intent'] ?? 'create';
			if ( 1 > $file || ( ! $storage && ! $cloud ) || ! in_array( $connection['config']['mode'] ?? null, array( 'upload', 'bidirectional' ), true ) || ( 'create' !== $intent && 'bidirectional' !== $connection['config']['mode'] ) || ( 'remote_delete' === $operation['command'] && ( ! $cloud || true !== $connection['config']['allow_delete'] ) ) ) {
				return self::vwv_error( 'mirror' );
			}
			$member  = VWV_File_Runtime::vwv_identity( $file, $operation['target']['version'] ?? '', $operation['target']['member'] ?? '' );
			$context = VWV_Policy::vwv_context( $file, $subject );
			if ( is_wp_error( $member ) || is_wp_error( $context ) || ( isset( $facts['type'] ) && 'remote_delete' === $operation['command'] && true !== VWV_Policy::vwv_check( $file, $subject, $context ) ) ) {
				return self::vwv_error( 'permission' );
			}
			if ( $storage ) {
				$input['key'] = $connection['config']['prefix'] . 'vaultweave/' . $file . '/' . $member['version'] . '/' . $member['id'];
			} else {
				if ( ! in_array( $intent, array( 'create', 'replace', 'delete' ), true ) || ! is_array( $operation['source'] ?? null ) ) {
					return self::vwv_error( 'destination' );
				}
				$input = array(
					'name' => $member['name'],
					'mime' => $member['mime'],
				);
				if ( 'remote_delete' === $operation['command'] ) {
					$mapped = self::vwv_mapped( $operation, $operation['source'] );
					if ( is_wp_error( $mapped ) || $mapped['mapping']['file'] !== $file ) {
						return self::vwv_error( 'delete_mapping' );
					}
				}
			}
		}
		return array(
			'allowed'   => true,
			'actor'     => $subject,
			'owner'     => $owner,
			'policy'    => $policy,
			'context'   => array(),
			'input'     => $input,
			'known_ids' => self::vwv_known( $operation, $state ),
		);
	}

	/**
	 * Withdraws only the unchanged native target of an authenticated removal.
	 *
	 * @since 1.0.0
	 * @param array $operation Exact current claimed changes operation.
	 * @param array $facts Actual Jobs payload, claim and immutable effect identity.
	 * @param array $removal Authenticated provider removal, excluding scope loss.
	 * @return array|WP_Error Read-back native retirement receipt or explicit review.
	 */
	public static function vwv_retire( array $operation, array $facts, array $removal ) {
		$authority  = self::vwv_authorize( $operation, $facts );
		$connection = self::vwv_connection( $operation );
		if ( is_wp_error( $authority ) || is_wp_error( $connection ) || 'changes' !== ( $operation['command'] ?? null ) || is_wp_error( self::vwv_active( $operation, $facts ) ) || true !== $connection['config']['allow_delete'] || 'bidirectional' !== $connection['config']['mode'] || true === ( $removal['scope_lost'] ?? null ) || ! ( true === ( $removal['removed'] ?? null ) || isset( $removal['deleted'] ) || 'deleted' === ( $removal['.tag'] ?? null ) ) ) {
			return self::vwv_error( 'retirement_authority' );
		}
		$source = 'dropbox' === $operation['provider'] ? array( 'path' => $removal['path_lower'] ?? '' ) : array( 'id' => $removal['id'] ?? '' );
		$mapped = self::vwv_mapped( $operation, $source );
		if ( is_wp_error( $mapped ) ) {
			return $mapped;
		}
		$file    = $mapped['mapping']['file'];
		$context = VWV_Policy::vwv_context( $file, $authority['actor'] );
		if ( is_wp_error( $context ) || true !== VWV_Policy::vwv_check( $file, $authority['actor'], $context ) ) {
			return self::vwv_error( 'retirement_permission' );
		}
		$receipt = self::vwv_digest( array( $operation['id'], $operation['effect'], $mapped['key'], $mapped['mapping']['manifest_sha256'] ) );
		$result  = VWV_Store::vwv_mutate_record(
			$file,
			static function ( array $record ) use ( $operation, $facts, $mapped, $receipt, $file, $context, $authority ) {
				$current = self::vwv_mapped( $operation, $mapped['source'] );
				if ( is_wp_error( self::vwv_active( $operation, $facts ) ) || is_wp_error( $current ) || $current !== $mapped || self::vwv_digest( $record ) !== $mapped['mapping']['manifest_sha256'] || true !== VWV_Policy::vwv_check( $file, $authority['actor'], $context ) ) {
					return self::vwv_error( 'retirement_changed' );
				}
				$integration = $record['integration'] ?? array();
				if ( ! is_array( $integration ) || ( isset( $integration['remote'] ) && ! is_array( $integration['remote'] ) ) ) {
					return self::vwv_error( 'retirement_metadata' );
				}
				$integration['remote']['retirement'] = array(
					'receipt'         => $receipt,
					'operation'       => $operation['id'],
					'effect'          => $operation['effect'],
					'mapping'         => $mapped['key'],
					'current'         => $record['current'],
					'manifest_sha256' => $mapped['mapping']['manifest_sha256'],
				);
				return array(
					'status'      => 'retired',
					'integration' => $integration,
				);
			}
		);
		if ( is_wp_error( $result ) || 'retired' !== ( $result['status'] ?? null ) || ( $result['integration']['remote']['retirement']['receipt'] ?? null ) !== $receipt || is_wp_error( self::vwv_active( $operation, $facts ) ) ) {
			return is_wp_error( $result ) ? $result : self::vwv_error( 'retirement_readback' );
		}
		return array(
			'file'    => $file,
			'receipt' => $receipt,
		);
	}

	/**
	 * Resolves only a completed scoped mapping whose whole native record is unchanged.
	 *
	 * @since 1.0.0
	 * @param array $operation Current exact provider connection and manager.
	 * @param array $source Typed provider identity, never a native path.
	 * @return array|WP_Error Complete original mapping and current target identity.
	 */
	private static function vwv_mapped( array $operation, array $source ) {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) || ! in_array( $operation['provider'], array( 'drive', 'dropbox', 'onedrive' ), true ) || count( $source ) !== 1 ) {
			return self::vwv_error( 'mapping' );
		}
		$wanted = 'dropbox' === $operation['provider'] ? ( $source['path'] ?? null ) : ( $source['id'] ?? null );
		if ( ! is_string( $wanted ) || '' === $wanted || 2048 < strlen( $wanted ) || preg_match( '/[\x00-\x1f\x7f]/', $wanted ) ) {
			return self::vwv_error( 'mapping' );
		}
		$found = null;
		foreach ( $state['remote_runtime']['mappings'] ?? array() as $key => $mapping ) {
			$prior  = $state['remote_runtime']['operations'][ $mapping['receipt'] ?? '' ] ?? null;
			$native = $mapping['source'] ?? ( $prior['source'] ?? null );
			if ( ! is_array( $prior ) || 'complete' !== ( $prior['status'] ?? null ) || ! in_array( $prior['command'] ?? null, array( 'import', 'mirror' ), true ) || $prior['provider'] !== $operation['provider'] || $prior['binding'] !== $operation['binding'] || ( $mapping['binding'] ?? null ) !== $operation['binding'] || ! is_array( $native ) ) {
				continue;
			}
			$value = 'dropbox' === $operation['provider'] ? ( $native['path'] ?? null ) : ( $native['id'] ?? null );
			if ( array_keys( $native ) !== array( 'dropbox' === $operation['provider'] ? 'path' : 'id' ) || ! is_string( $value ) || ( 'dropbox' === $operation['provider'] ? strtolower( $value ) !== strtolower( $wanted ) : $value !== $wanted ) ) {
				continue;
			}
			if ( hash( 'sha256', $operation['provider'] . ':' . $operation['binding']['root'] . ':' . wp_json_encode( $native ) ) !== $key || ( $prior['id'] ?? null ) !== $mapping['receipt'] || ( 'import' === $prior['command'] ? ( $prior['file'] ?? 0 ) : ( $prior['target']['file'] ?? 0 ) ) !== ( $mapping['file'] ?? null ) ) {
				return self::vwv_error( 'mapping_changed' );
			}
			$file   = $mapping['file'] ?? 0;
			$record = is_int( $file ) && 0 < $file ? VWV_Store::vwv_record( $file ) : self::vwv_error( 'mapping_target' );
			if ( null !== $found || is_wp_error( $record ) || 'protected' !== ( $record['status'] ?? null ) || ! self::vwv_hex( $mapping['current'] ?? null, 24 ) || $record['current'] !== $mapping['current'] || ! self::vwv_hex( $mapping['manifest_sha256'] ?? null ) || ! hash_equals( $mapping['manifest_sha256'], self::vwv_digest( $record ) ) ) {
				return self::vwv_error( 'mapping_changed' );
			}
			$found = array(
				'key'     => $key,
				'mapping' => $mapping,
				'source'  => $native,
			);
		}
		return is_array( $found ) ? $found : self::vwv_error( 'mapping_missing' );
	}

	/**
	 * Require the current saved manager and exact enabled connection generation.
	 *
	 * @param array $operation Native operation.
	 * @return array|WP_Error Current private connection; never returned to UI.
	 */
	private static function vwv_connection( array $operation ) {
		$state      = VWV_Admission::vwv_read();
		$provider   = $operation['provider'] ?? '';
		$connection = is_wp_error( $state ) ? null : ( $state['remote']['providers'][ $provider ] ?? null );
		if ( ! is_string( $provider ) || ! array_key_exists( $provider, VWV_Remote::vwv_providers() ) || ! self::vwv_hex( $operation['id'] ?? null ) || ! is_array( $connection ) || true !== ( $connection['config']['enabled'] ?? null ) || ! is_int( $connection['subject'] ?? null ) || 1 > $connection['subject'] || ! get_userdata( $connection['subject'] ) || ! user_can( $connection['subject'], 'manage_vwv' ) || array(
			'revision' => $connection['revision'] ?? null,
			'root'     => $connection['root'] ?? null,
		) !== ( $operation['binding'] ?? null ) ) {
			return self::vwv_error( 'connection' );
		}
		return $connection;
	}

	/**
	 * Verify the actual executing job, stored operation and nonexpiring effect.
	 *
	 * @param array $operation Current operation or native child candidate.
	 * @param array $facts Exact request-local Runtime worker facts.
	 * @param bool  $child Whether native child creation may be authorized.
	 * @return true|WP_Error Exact active authority.
	 */
	private static function vwv_active( array $operation, array $facts, $child = false ) {
		$state      = VWV_Admission::vwv_read();
		$connection = self::vwv_connection( $operation );
		$receipt    = $facts['receipt'] ?? '';
		$current    = is_wp_error( $state ) ? null : ( $state['remote_runtime']['operations'][ $receipt ] ?? null );
		if ( is_wp_error( $connection ) || ! is_array( $current ) || 'vwv_remote' !== ( $facts['type'] ?? null ) || ! is_int( $facts['id'] ?? null ) || ! is_array( $facts['payload'] ?? null ) || array(
			'receipt' => $receipt,
			'step'    => $current['step'] ?? null,
		) !== $facts['payload'] || ( $current['id'] ?? null ) !== $receipt || 'running' !== ( $current['status'] ?? null ) || ! self::vwv_hex( $facts['effect'] ?? null, 32 ) || ( $current['effect'] ?? null ) !== $facts['effect'] || ( $current['job'] ?? null ) !== $facts['id'] || ! VWV_Jobs::vwv_is_executing_identity( 'vwv_remote', $facts['id'], $facts['payload'] ) || ! in_array( get_current_user_id(), array( 0, $connection['subject'] ), true ) || ( $current['actor'] ?? null ) !== $connection['subject'] || $current['provider'] !== $operation['provider'] || $current['binding'] !== $operation['binding'] ) {
			return self::vwv_error( 'claim' );
		}
		if ( $operation !== $current && ( ! $child || ( $operation['parent'] ?? null ) !== $current['id'] || ( $operation['actor'] ?? null ) !== $current['actor'] || 'import' !== ( $operation['command'] ?? null ) || 0 !== ( $operation['job'] ?? null ) || '' !== ( $operation['effect'] ?? null ) || isset( $state['remote_runtime']['operations'][ $operation['id'] ] ) ) ) {
			return self::vwv_error( 'operation' );
		}
		return true;
	}

	/**
	 * Return bounded native resource IDs already mapped under the exact root.
	 *
	 * @param array $operation Current operation.
	 * @param array $state Current Admission state.
	 * @return array Native IDs only.
	 */
	private static function vwv_known( array $operation, array $state ) {
		$result = array();
		foreach ( $state['remote_runtime']['mappings'] ?? array() as $key => $mapping ) {
			$prior = $state['remote_runtime']['operations'][ $mapping['receipt'] ?? '' ] ?? null;
			if ( is_array( $prior ) && $prior['provider'] === $operation['provider'] && $prior['binding'] === $operation['binding'] && ( $mapping['binding'] ?? null ) === $operation['binding'] && 'complete' === ( $prior['status'] ?? null ) && count( $result ) < 1000 ) {
				$source = array_key_exists( 'source', $mapping ) ? $mapping['source'] : ( $prior['source'] ?? null );
				$id     = is_array( $source ) && array_keys( $source ) === array( 'id' ) ? $source['id'] : null;
				if ( array_key_exists( 'source', $mapping ) ) {
					if ( ! is_array( $source ) || hash( 'sha256', $operation['provider'] . ':' . $operation['binding']['root'] . ':' . wp_json_encode( $source ) ) !== $key || ( $prior['id'] ?? null ) !== ( $mapping['receipt'] ?? null ) || ! in_array( $prior['command'] ?? null, array( 'import', 'mirror' ), true ) || ( 'import' === $prior['command'] ? ( $prior['file'] ?? 0 ) : ( $prior['target']['file'] ?? 0 ) ) !== ( $mapping['file'] ?? null ) ) {
						continue;
					}
					$record = is_int( $mapping['file'] ?? null ) ? VWV_Store::vwv_record( $mapping['file'] ) : self::vwv_error( 'mapping' );
					if ( is_wp_error( $record ) || 'protected' !== ( $record['status'] ?? null ) || ! self::vwv_hex( $mapping['current'] ?? null, 24 ) || ! self::vwv_hex( $mapping['manifest_sha256'] ?? null ) ) {
						continue;
					}
				}
				if ( is_string( $id ) && '' !== $id && 256 >= strlen( $id ) && ! preg_match( '/[\x00-\x1f\x7f]/', $id ) ) {
					$result[] = $id;
				}
			}
		}
		return array_values( array_unique( $result ) );
	}

	/**
	 * Obtain one exclusively owned directory and prove its native HTTP denial.
	 *
	 * @param array $operation Exact running operation.
	 * @param array $facts Actual Runtime worker facts.
	 * @return array|WP_Error Parent workspace expected by the existing Runtime.
	 */
	public static function vwv_workspace( array $operation, array $facts ) {
		$config = self::vwv_directory( $operation, $facts, true );
		if ( is_wp_error( $config ) ) {
			return $config;
		}
		$certificate = self::vwv_certificate( $operation, $config );
		if ( is_wp_error( $certificate ) || is_wp_error( self::vwv_active( $operation, $facts ) ) ) {
			return self::vwv_error( 'certificate' );
		}
		return array(
			'root'          => wp_normalize_path( dirname( $config['root'] ) ),
			'revision'      => $config['revision'],
			'configuration' => $config['configuration'],
			'receipt'       => self::vwv_digest( $config ),
			'denied'        => true,
		);
	}

	/**
	 * Validate or exclusively create a remote directory. No uncertain adoption.
	 *
	 * @param array $operation Exact running operation.
	 * @param array $facts Actual Runtime worker facts.
	 * @param bool  $create Permit exclusive first creation.
	 * @return array|WP_Error Exact private Source configuration.
	 */
	private static function vwv_directory( array $operation, array $facts, $create = false ) {
		$authority = self::vwv_operation_authority( $operation, $facts );
		$parent    = VWV_File_Runtime::vwv_workspace();
		$choices   = VWV_Source_UI::vwv_configuration();
		if ( is_wp_error( $authority ) || is_wp_error( $parent ) || is_wp_error( $choices ) || ! is_int( $choices['revision'] ?? null ) ) {
			return self::vwv_error( 'workspace' );
		}
		$root    = wp_normalize_path( $parent['path'] ) . '/vwv-remote-' . $operation['id'];
		$config  = array(
			'root'          => $root,
			'revision'      => substr( self::vwv_digest( array( home_url( '/' ), $root, $operation['binding'], $choices['revision'] ) ), 0, 32 ),
			'configuration' => $choices['revision'],
			'base_url'      => '',
			'owner'         => $authority['owner'],
			'policy'        => $authority['policy'],
		);
		$binding = array(
			'schema'    => 1,
			'operation' => $operation['id'],
			'site'      => home_url( '/' ),
			'config'    => self::vwv_digest( $config ),
		);
		$marker  = $root . '/.vwv-remote';
		try {
			if ( ! file_exists( $root ) ) {
				if ( ! $create || is_wp_error( self::vwv_active( $operation, $facts ) ) ) {
					return self::vwv_error( 'workspace' );
				}
				if ( ! class_exists( 'WP_Filesystem_Direct' ) ) {
					require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
					require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
				}
				$filesystem = new WP_Filesystem_Direct( null );
				if ( ! $filesystem->mkdir( $root, FS_CHMOD_DIR ) ) {
					return self::vwv_error( 'creation' );
				}
				$binding['nonce'] = bin2hex( random_bytes( 20 ) );
				$body             = wp_json_encode(
					array(
						'binding' => $binding,
						'mac'     => hash_hmac( 'sha256', wp_json_encode( $binding ), wp_salt( 'auth' ) ),
					)
				);
				$stream           = new SplFileObject( $marker, 'x+b' );
				if ( ! is_string( $body ) || strlen( $body ) !== $stream->fwrite( $body ) || ! $stream->fflush() ) {
					return self::vwv_error( 'marker' );
				}
				$stream = null;
			}
			if ( is_link( $root ) || wp_normalize_path( (string) realpath( $root ) ) !== $root || ! VWV_Vault::vwv_contained( $marker, $parent['path'] ) || filesize( $marker ) > 4096 ) {
				return self::vwv_error( 'marker' );
			}
			$reader = new SplFileObject( $marker, 'rb' );
			$value  = json_decode( $reader->fread( 4096 ), true );
			if ( ! is_array( $value ) || array_keys( $value ) !== array( 'binding', 'mac' ) || ! is_array( $value['binding'] ) || ! self::vwv_hex( $value['binding']['nonce'] ?? null, 40 ) || ! self::vwv_hex( $value['mac'] ) || ! hash_equals( hash_hmac( 'sha256', wp_json_encode( $value['binding'] ), wp_salt( 'auth' ) ), $value['mac'] ) ) {
				return self::vwv_error( 'marker' );
			}
			unset( $value['binding']['nonce'], $binding['nonce'] );
			if ( $value['binding'] !== $binding || is_wp_error( self::vwv_active( $operation, $facts ) ) ) {
				return self::vwv_error( 'changed' );
			}
			return $config;
		} catch ( Throwable $error ) {
			return self::vwv_error( 'workspace' );
		}
	}

	/**
	 * Validate the marker for Native mapping; it is never a substitute certificate.
	 *
	 * @param array $config Source Host's current exact private configuration.
	 * @return string|WP_Error Owned relative challenge marker.
	 */
	public static function vwv_mapping_marker( array $config ) {
		$root = $config['root'] ?? '';
		if ( ! is_string( $root ) || ! preg_match( '/^vwv-remote-([a-f0-9]{64})$/D', basename( $root ), $matches ) ) {
			return self::vwv_error( 'marker' );
		}
		$state = VWV_Admission::vwv_read();
		$op    = is_wp_error( $state ) ? null : ( $state['remote_runtime']['operations'][ $matches[1] ] ?? null );
		if ( ! is_array( $op ) ) {
			return self::vwv_error( 'marker' );
		}
		$facts = self::vwv_facts( $op );
		$owned = self::vwv_directory( $op, $facts );
		return ! is_wp_error( $owned ) && $owned === $config ? '.vwv-remote' : self::vwv_error( 'marker' );
	}

	/**
	 * Produce the exact current Source Host private certificate, including HTTP.
	 *
	 * @param array $operation Exact running operation.
	 * @param array $config Verified private configuration.
	 * @return array|WP_Error Genuine Source certificate.
	 */
	private static function vwv_certificate( array $operation, array $config ) {
		$binding = array(
			'kind'            => 'private',
			'selector'        => 'remote-' . substr( $operation['id'], 0, 48 ),
			'revision'        => $config['revision'],
			'root_digest'     => VWV_Source_Runtime::vwv_digest( $config['root'] ),
			'base_url_digest' => VWV_Source_Runtime::vwv_digest( '' ),
			'configuration'   => $config['configuration'],
		);
		$result  = VWV_Source_Host::vwv_certificate( 'private', $binding, $config );
		return is_array( $result ) && array_intersect_key( $result, $binding ) === $binding && is_int( $result['checked'] ?? null ) && $result['checked'] <= time() && $result['checked'] >= time() - 300 && self::vwv_hex( $result['evidence'] ?? null ) ? $result : self::vwv_error( 'certificate' );
	}

	/**
	 * Recheck ownership and the exact current private HTTP certificate.
	 *
	 * @param array $operation Running operation.
	 * @param array $workspace Runtime's final owned workspace descriptor.
	 * @param array $facts Actual worker facts.
	 * @return array|WP_Error Current Source private certificate.
	 */
	public static function vwv_boundary( array $operation, array $workspace, array $facts ) {
		$config = self::vwv_directory( $operation, $facts );
		if ( is_wp_error( $config ) || ( $workspace['root'] ?? null ) !== $config['root'] || ( $workspace['revision'] ?? null ) !== $config['revision'] || ( $workspace['configuration'] ?? null ) !== $config['configuration'] || ( $workspace['receipt'] ?? null ) !== self::vwv_digest( $config ) ) {
			return self::vwv_error( 'workspace' );
		}
		return self::vwv_certificate( $operation, $config );
	}

	/**
	 * Read exact logical source bytes only inside the actual claimed operation.
	 *
	 * @param array    $operation Current running operation.
	 * @param array    $facts Current Runtime facts.
	 * @param array    $selection Exact prior member, or empty current selection.
	 * @param callable $consume Synchronous native consumer.
	 * @return array|WP_Error Consumer receipt; no private paths may escape.
	 */
	public static function vwv_reader( array $operation, array $facts, array $selection, callable $consume ) {
		$authority = self::vwv_authorize( $operation, $facts );
		$file      = $operation['target']['file'] ?? 0;
		if ( is_wp_error( $authority ) || is_wp_error( self::vwv_active( $operation, $facts ) ) || 1 > $file || ( $selection && ( array_keys( $selection ) !== array( 'file', 'version', 'member' ) || $selection['file'] !== $file ) ) || count( self::$vwv_readers ) >= 8 ) {
			return self::vwv_error( 'reader' );
		}
		if ( in_array( $operation['provider'], array( 'drive', 'dropbox', 'onedrive' ), true ) && 'mirror' === $operation['command'] ) {
			$workspace = self::vwv_workspace( $operation, $facts );
			$expected  = array(
				'file'    => $file,
				'version' => $operation['target']['version'] ?? '',
				'member'  => $operation['target']['member'] ?? '',
			);
			if ( is_wp_error( $workspace ) || $selection !== $expected ) {
				return self::vwv_error( 'reader_boundary' );
			}
		}
		$identity = VWV_File_Runtime::vwv_identity( $file, $selection['version'] ?? '', $selection['member'] ?? '' );
		$context  = VWV_Policy::vwv_context( $file, $authority['actor'] );
		if ( is_wp_error( $identity ) || is_wp_error( $context ) || true !== VWV_Policy::vwv_check( $file, $authority['actor'], $context ) ) {
			return self::vwv_error( 'permission' );
		}
		$proof                     = new stdClass();
		$key                       = spl_object_id( $proof );
		$record                    = array( $proof, $operation, $facts, $identity, $authority['actor'], $context, get_current_user_id(), wp_get_session_token() );
		self::$vwv_readers[ $key ] = $record;
		try {
			return VWV_File_Runtime::vwv_with_remote_plaintext( $file, $identity['version'], $identity['id'], $proof, $consume );
		} finally {
			unset( self::$vwv_readers[ $key ] );
		}
	}

	/**
	 * Verify an opaque live reader proof; no browser or serialized equivalent works.
	 *
	 * @param object $proof Exact request-local proof object.
	 * @param int    $file Exact native file.
	 * @param string $version Optional exact version restriction.
	 * @param string $member Optional exact member restriction.
	 * @return array|WP_Error Current real subject and sealed Policy context.
	 */
	public static function vwv_reader_authority( object $proof, $file, $version = '', $member = '' ) {
		$value = self::$vwv_readers[ spl_object_id( $proof ) ] ?? null;
		if ( ! is_array( $value ) || $value[0] !== $proof || $value[3]['file'] !== $file || ( '' !== $version && $value[3]['version'] !== $version ) || ( '' !== $member && $value[3]['id'] !== $member ) || get_current_user_id() !== $value[6] || wp_get_session_token() !== $value[7] || is_wp_error( self::vwv_authorize( $value[1], $value[2] ) ) || is_wp_error( self::vwv_active( $value[1], $value[2] ) ) || VWV_File_Runtime::vwv_identity( $file, $value[3]['version'], $value[3]['id'] ) !== $value[3] || true !== VWV_Policy::vwv_check( $file, $value[4], $value[5] ) ) {
			return self::vwv_error( 'reader_proof' );
		}
		return array(
			'actor'    => $value[4],
			'context'  => $value[5],
			'identity' => $value[3],
		);
	}

	/**
	 * Never infer an absent effect from elapsed time or a quiet queue.
	 *
	 * @param array $operation Uncertain operation.
	 * @param array $facts Native reconciliation facts.
	 * @return WP_Error Explicit unavailable proof; uncertain effects stay retained.
	 */
	public static function vwv_reconcile( array $operation, array $facts ) {
		return self::vwv_error( is_wp_error( self::vwv_connection( $operation ) ) || ! $facts ? 'connection' : 'reconciliation_required' );
	}

	/**
	 * Derive exact job facts; the native Jobs validator still proves them.
	 *
	 * @param array $operation Stored running operation.
	 * @return array Facts with no credentials.
	 */
	private static function vwv_facts( array $operation ) {
		return array(
			'type'    => 'vwv_remote',
			'id'      => $operation['job'],
			'payload' => array(
				'receipt' => $operation['id'],
				'step'    => $operation['step'],
			),
			'receipt' => $operation['id'],
			'effect'  => $operation['effect'],
		);
	}

	/**
	 * Hash deterministic private binding data.
	 *
	 * @param mixed $value Typed native value.
	 * @return string SHA-256 digest.
	 */
	private static function vwv_digest( $value ) {
		return hash( 'sha256', wp_json_encode( $value ) );
	}

	/**
	 * Validate lowercase native hexadecimal identities.
	 *
	 * @param mixed $value Candidate.
	 * @param int   $length Exact length.
	 * @return bool Valid identity.
	 */
	private static function vwv_hex( $value, $length = 64 ) {
		return is_string( $value ) && strlen( $value ) === $length && ctype_xdigit( $value ) && strtolower( $value ) === $value;
	}

	/**
	 * Return pathless setup or authority failure.
	 *
	 * @param string $reason Internal fixed reason.
	 * @return WP_Error Safe failure.
	 */
	private static function vwv_error( $reason ) {
		return new WP_Error( 'vwv_remote_host_' . $reason, __( 'This remote operation is unavailable or requires review.', 'vaultweave' ) );
	}
	/**
	 * Issue a short reusable provider capability after current native checks.
	 *
	 * @param int    $file Protected native file.
	 * @param string $version Exact native version or current selection.
	 * @param string $member Exact native member or primary selection.
	 * @param array  $context Independently sealed current Policy context.
	 * @param int    $ttl Maximum requested lifetime in seconds.
	 * @param string $provider Optional fixed approved provider selector.
	 * @return array|WP_Error Request-local URL or controlled-fallback reason.
	 */
	public static function vwv_signed( int $file, string $version, string $member, array $context, int $ttl = 300, string $provider = '' ): array|WP_Error {
		$providers = array( 'cloudfront', 's3', 'r2', 'wasabi', 'digitalocean' );
		if ( 1 > $file || 1 > $ttl || 300 < $ttl || ( '' !== $provider && ! in_array( $provider, $providers, true ) ) || ! is_callable( array( VWV_Policy::class, 'vwv_signed_delivery' ) ) ) {
			return self::vwv_error( 'signed_unavailable' );
		}
		$state    = VWV_Admission::vwv_read();
		$actor    = get_current_user_id();
		$session  = wp_get_session_token();
		$identity = VWV_File_Runtime::vwv_identity( $file, $version, $member );
		$settings = VWV_File_Services::vwv_settings( $file );
		$record   = VWV_Store::vwv_record( $file );
		$policy   = is_wp_error( $state ) ? $state : VWV_Policy::vwv_signed_delivery( $state, $file, $actor, $context, $ttl );
		if ( is_wp_error( $identity ) || is_wp_error( $settings ) || is_wp_error( $record ) || is_wp_error( $policy ) || true === $settings['view_only'] || true === $settings['stamp'] || 0 < $settings['preview_seconds'] ) {
			return self::vwv_error( 'signed_controlled' );
		}
		foreach ( '' === $provider ? $providers : array( $provider ) as $selected ) {
			$connection = self::vwv_signed_connection( $state, $selected );
			if ( is_wp_error( $connection ) || 'provider_signed' !== $connection['config']['delivery'] ) {
				continue;
			}
			$origin = 'cloudfront' === $selected ? ( $connection['config']['origin_provider'] ?? '' ) : $selected;
			$stored = self::vwv_signed_connection( $state, $origin );
			$object = is_wp_error( $stored ) ? $stored : self::vwv_signed_object( $state, $origin, $stored, $record, $identity );
			if ( is_wp_error( $object ) ) {
				continue;
			}
			$binding = array(
				'revision' => $stored['revision'],
				'root'     => $stored['root'],
			);
			$source  = 'cloudfront' === $selected ? array( 'key' => $object['source']['key'] ) : $object['source'];
			$head    = VWV_Remote::vwv_request( $origin, 'head', $source, $binding );
			$headers = is_wp_error( $head ) ? array() : ( $head['data']['headers'] ?? array() );
			if ( is_wp_error( $head ) || (int) ( $headers['content-length'] ?? -1 ) !== $identity['size'] || ( $headers['etag'] ?? null ) !== $object['object']['etag'] || ( 'cloudfront' !== $selected && '' !== $object['object']['version_id'] && 'r2' !== $origin && ( $headers['x-amz-version-id'] ?? null ) !== $object['object']['version_id'] ) || 'application/octet-stream' !== ( $headers['content-type'] ?? null ) || ! str_starts_with( $headers['content-disposition'] ?? '', 'attachment;' ) ) {
				continue;
			}
			if ( 'cloudfront' !== $selected ) {
				$private = VWV_Remote::vwv_request( $origin, 'origin_proof', $object['source'], $binding );
				if ( is_wp_error( $private ) || true !== ( $private['data']['verified'] ?? null ) ) {
					continue;
				}
			}
			$deadline = $policy['expires_at'];
			$lifetime = min( $ttl, $deadline - time() );
			foreach ( array( $connection, $stored ) as $credential_connection ) {
				$credential_expiry = $credential_connection['config']['credentials_expire_at'] ?? 0;
				if ( is_int( $credential_expiry ) && 0 < $credential_expiry ) {
					$deadline = min( $deadline, $credential_expiry - 30 );
					$lifetime = min( $lifetime, $credential_expiry - time() - 30 );
				}
			}
			if ( 1 > $lifetime ) {
				return self::vwv_error( 'signed_expired' );
			}
			$input = array_merge(
				$source,
				array(
					'ttl'           => $lifetime,
					'download_name' => $identity['name'],
				)
			);
			$bound = array(
				'revision' => $connection['revision'],
				'root'     => $connection['root'],
			);
			$proof = array();
			if ( 'cloudfront' === $selected ) {
				$descriptor = VWV_Remote::vwv_request( $origin, 'origin_descriptor', $source, $binding );
				if ( is_wp_error( $descriptor ) ) {
					continue;
				}
				$input['origin'] = $descriptor['data'];
				$proof           = VWV_Remote::vwv_request( 'cloudfront', 'origin_proof', $input, $bound );
				if ( is_wp_error( $proof ) || true !== ( $proof['data']['verified'] ?? null ) ) {
					continue;
				}
			}
			$remaining = min( $lifetime, $deadline - time() );
			if ( 1 > $remaining ) {
				return self::vwv_error( 'signed_expired' );
			}
			$input['ttl'] = $remaining;
			$reply        = VWV_Remote::vwv_request( $selected, 'sign', $input, $bound );
			$data         = is_wp_error( $reply ) ? array() : ( $reply['data'] ?? array() );
			if ( is_wp_error( $reply ) || ! self::vwv_signed_url( $data, $selected, $connection, $source, $policy['expires_at'] ) ) {
				continue;
			}
			if ( 'cloudfront' === $selected && is_wp_error( self::vwv_signed_probe( $data['url'], $identity['size'], $object['object']['etag'] ) ) ) {
				continue;
			}
			if ( 'cloudfront' === $selected ) {
				$current_proof = VWV_Remote::vwv_request( 'cloudfront', 'origin_proof', $input, $bound );
				if ( is_wp_error( $current_proof ) || ( $current_proof['data'] ?? null ) !== ( $proof['data'] ?? null ) ) {
					return self::vwv_error( 'signed_origin_changed' );
				}
			}
			$fresh        = VWV_Admission::vwv_read();
			$fresh_policy = is_wp_error( $fresh ) ? $fresh : VWV_Policy::vwv_signed_delivery( $fresh, $file, $actor, $context, max( 1, $data['expires_at'] - time() ) );
			if ( get_current_user_id() !== $actor || wp_get_session_token() !== $session || is_wp_error( $fresh_policy ) || ( $fresh_policy['fingerprint'] ?? null ) !== ( $policy['fingerprint'] ?? null ) || VWV_Store::vwv_record( $file ) !== $record || VWV_File_Runtime::vwv_identity( $file, $identity['version'], $identity['id'] ) !== $identity || VWV_File_Services::vwv_settings( $file ) !== $settings || ( $fresh['remote']['providers'][ $selected ] ?? null ) !== $connection || ( $fresh['remote']['providers'][ $origin ] ?? null ) !== $stored || self::vwv_signed_object( $fresh, $origin, $stored, $record, $identity ) !== $object || $data['expires_at'] <= time() ) {
				return self::vwv_error( 'signed_changed' );
			}
			return array(
				'url'        => $data['url'],
				'expires_at' => $data['expires_at'],
				'reusable'   => true,
			);
		}
		return self::vwv_error( 'signed_controlled' );
	}

	/**
	 * Read only an enabled current configured manager-owned service connection.
	 *
	 * @param array  $state Current authoritative state.
	 * @param string $provider Approved provider.
	 * @return array|WP_Error Exact private connection, never a public DTO.
	 */
	private static function vwv_signed_connection( array $state, string $provider ): array|WP_Error {
		if ( ! in_array( $provider, array( 'cloudfront', 's3', 'r2', 'wasabi', 'digitalocean' ), true ) ) {
			return self::vwv_error( 'signed_origin' );
		}
		$value = $state['remote']['providers'][ $provider ] ?? null;
		if ( ! is_array( $value ) || true !== ( $value['config']['enabled'] ?? null ) || ! is_int( $value['subject'] ?? null ) || ! get_userdata( $value['subject'] ) || ! user_can( $value['subject'], 'manage_vwv' ) || ! is_int( $value['revision'] ?? null ) || 1 > $value['revision'] || ! self::vwv_hex( $value['root'] ?? null ) ) {
			return self::vwv_error( 'signed_connection' );
		}
		return $value;
	}

	/**
	 * Resolve one exact acknowledged storage association without a second map.
	 *
	 * @param array  $state Current state.
	 * @param string $provider Approved storage provider.
	 * @param array  $connection Exact private connection.
	 * @param array  $record Current native file record.
	 * @param array  $identity Exact native member identity.
	 * @return array|WP_Error Exact mapping or controlled-fallback reason.
	 */
	private static function vwv_signed_object( array $state, string $provider, array $connection, array $record, array $identity ): array|WP_Error {
		$mappings = $state['remote_runtime']['mappings'] ?? array();
		if ( ! is_array( $mappings ) || 2000 < count( $mappings ) ) {
			return self::vwv_error( 'signed_association' );
		}
		$found = null;
		foreach ( $mappings as $key => $mapping ) {
			if ( ! is_array( $mapping ) ) {
				return self::vwv_error( 'signed_association' );
			}
			$object = $mapping['object'] ?? null;
			if ( ! is_array( $object ) || ( $mapping['file'] ?? null ) !== $identity['file'] || ( $object['version'] ?? null ) !== $identity['version'] || ( $object['member'] ?? null ) !== $identity['id'] ) {
				continue;
			}
			$source = $mapping['source'] ?? null;
			if ( ! self::vwv_hex( $mapping['receipt'] ?? null ) || ! is_array( $source ) || ! in_array( array_keys( $source ), array( array( 'key' ), array( 'key', 'version_id' ) ), true ) || ! is_string( $source['key'] ?? null ) || '' === $source['key'] || 2048 < strlen( $source['key'] ) || preg_match( '/[\x00-\x1f\x7f]/', $source['key'] ) || ( isset( $source['version_id'] ) && ( ! is_string( $source['version_id'] ) || '' === $source['version_id'] || 2048 < strlen( $source['version_id'] ) || preg_match( '/[\x00-\x1f\x7f]/', $source['version_id'] ) ) ) ) {
				return self::vwv_error( 'signed_stale' );
			}
			$prior                = $state['remote_runtime']['operations'][ $mapping['receipt'] ] ?? null;
			$association_provider = is_array( $prior ) ? ( $prior['provider'] ?? null ) : null;
			$association_binding  = is_array( $prior ) ? ( $prior['binding'] ?? null ) : null;
			if ( ! in_array( $association_provider, array( 's3', 'r2', 'wasabi', 'digitalocean' ), true ) || ! is_array( $association_binding ) || array_keys( $association_binding ) !== array( 'revision', 'root' ) || ! is_int( $association_binding['revision'] ) || 1 > $association_binding['revision'] || ! self::vwv_hex( $association_binding['root'] ) ) {
				return self::vwv_error( 'signed_stale' );
			}
			if ( ! is_array( $prior ) || 'mirror' !== ( $prior['command'] ?? null ) || 'complete' !== ( $prior['status'] ?? null ) || ( $provider === $association_provider && array(
				'revision' => $connection['revision'],
				'root'     => $connection['root'],
			) !== $association_binding ) || ( $mapping['binding'] ?? null ) !== $association_binding || ( $prior['binding'] ?? null ) !== $mapping['binding'] || ( $prior['result']['object'] ?? null ) !== $object || ( $prior['id'] ?? null ) !== ( $object['operation'] ?? null ) || $mapping['receipt'] !== $object['operation'] || '' !== ( $prior['effect'] ?? null ) || 1 !== ( $object['schema'] ?? null ) || ! self::vwv_hex( $object['effect'] ?? null, 32 ) || ( $object['sha256'] ?? null ) !== $identity['sha256'] || ( $object['size'] ?? null ) !== $identity['size'] || ( $mapping['current'] ?? null ) !== $record['current'] || hash( 'sha256', wp_json_encode( $record ) ) !== ( $mapping['manifest_sha256'] ?? null ) || ( $mapping['source'] ?? null ) !== ( $object['source'] ?? null ) || ! is_array( $mapping['source'] ) || hash( 'sha256', $association_provider . ':' . $association_binding['root'] . ':' . wp_json_encode( $mapping['source'] ) ) !== $key || ! is_int( $object['acknowledged_at'] ?? null ) || 1 > $object['acknowledged_at'] || time() < $object['acknowledged_at'] || 'application/octet-stream' !== ( $object['content_type'] ?? null ) || ( $object['download_name'] ?? null ) !== $identity['name'] || ( $source['version_id'] ?? '' ) !== ( 'r2' === $association_provider ? '' : ( $object['version_id'] ?? '' ) ) || ! is_string( $object['etag'] ?? null ) || '' === $object['etag'] || ! is_string( $object['version_id'] ?? null ) || ! self::vwv_hex( $object['acknowledgement_sha256'] ?? null ) || hash(
				'sha256',
				wp_json_encode(
					array(
						'etag'       => $object['etag'],
						'version_id' => $object['version_id'],
					)
				)
			) !== $object['acknowledgement_sha256'] ) {
				return self::vwv_error( 'signed_stale' );
			}
			// A valid independent provider mirror is not a selected-provider candidate.
			if ( $provider !== $association_provider ) {
				continue;
			}
			if ( null !== $found ) {
				return self::vwv_error( 'signed_ambiguous' );
			}
			$found = $mapping;
		}
		return is_array( $found ) ? $found : self::vwv_error( 'signed_association' );
	}

	/**
	 * Validate an adapter URL against an exact configured fixed origin.
	 *
	 * @param array  $data Actual signing reply.
	 * @param string $provider Selected provider.
	 * @param array  $connection Current private connection.
	 * @param array  $source Acknowledged scoped object selector.
	 * @param int    $expiry Current Policy maximum expiry.
	 * @return bool Whether the request-local response is bounded and exact.
	 */
	private static function vwv_signed_url( array $data, string $provider, array $connection, array $source, int $expiry ): bool {
		$url = $data['url'] ?? null;
		if ( ! is_string( $url ) || 32768 < strlen( $url ) || preg_match( '/[\x00-\x20\x7f]/', $url ) || true !== ( $data['reusable'] ?? null ) || ! is_int( $data['expires_at'] ?? null ) || $data['expires_at'] <= time() || $data['expires_at'] > min( time() + 300, $expiry ) ) {
			return false;
		}
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? null ) || ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) || isset( $parts['fragment'] ) || isset( $parts['port'] ) || ! is_string( $parts['query'] ?? null ) || '' === $parts['query'] ) {
			return false;
		}
		$query = array();
		foreach ( explode( '&', $parts['query'] ) as $pair ) {
			$entry = explode( '=', $pair, 2 );
			$name  = rawurldecode( $entry[0] );
			$value = isset( $entry[1] ) ? rawurldecode( $entry[1] ) : '';
			if ( isset( $query[ $name ] ) || preg_match( '/[\x00-\x1f\x7f]/', $name . $value ) ) {
				return false;
			}
			$query[ $name ] = $value;
		}
		$allowed = 'cloudfront' === $provider ? array( 'Expires', 'Signature', 'Key-Pair-Id', 'Hash-Algorithm' ) : array( 'X-Amz-Algorithm', 'X-Amz-Credential', 'X-Amz-Date', 'X-Amz-Expires', 'X-Amz-SignedHeaders', 'X-Amz-Security-Token', 'X-Amz-Signature', 'versionId', 'response-content-disposition', 'response-content-type', 'response-cache-control' );
		if ( array_diff( array_keys( $query ), $allowed ) ) {
			return false;
		}
		if ( 'cloudfront' === $provider ) {
			if ( ( $query['Expires'] ?? null ) !== (string) $data['expires_at'] || ( $query['Key-Pair-Id'] ?? null ) !== ( $connection['config']['public_key_id'] ?? null ) || 'SHA256' !== ( $query['Hash-Algorithm'] ?? null ) || ! is_string( $query['Signature'] ?? null ) || ! preg_match( '/^[A-Za-z0-9_~-]{32,2048}$/D', $query['Signature'] ) ) {
				return false;
			}
		} elseif ( 'AWS4-HMAC-SHA256' !== ( $query['X-Amz-Algorithm'] ?? null ) || 'host' !== ( $query['X-Amz-SignedHeaders'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $query['X-Amz-Signature'] ?? '' ) || ! preg_match( '/^[0-9]{8}T[0-9]{6}Z$/D', $query['X-Amz-Date'] ?? '' ) || ! ctype_digit( $query['X-Amz-Expires'] ?? '' ) || 1 > (int) $query['X-Amz-Expires'] || 300 < (int) $query['X-Amz-Expires'] || ( $query['versionId'] ?? '' ) !== ( $source['version_id'] ?? '' ) || 'application/octet-stream' !== ( $query['response-content-type'] ?? null ) || 'private, no-store' !== ( $query['response-cache-control'] ?? null ) || ! str_starts_with( $query['response-content-disposition'] ?? '', 'attachment;' ) ) {
			return false;
		}
		if ( 'cloudfront' !== $provider ) {
			$date       = DateTimeImmutable::createFromFormat( '!Ymd\THis\Z', $query['X-Amz-Date'], new DateTimeZone( 'UTC' ) );
			$region     = $connection['config']['region'] ?? '';
			$scope      = substr( $query['X-Amz-Date'], 0, 8 ) . '/' . $region . '/s3/aws4_request';
			$credential = $query['X-Amz-Credential'] ?? '';
			if ( false === $date || $date->format( 'Ymd\THis\Z' ) !== $query['X-Amz-Date'] || $date->getTimestamp() > time() + 5 || $date->getTimestamp() + (int) $query['X-Amz-Expires'] !== $data['expires_at'] || ! is_string( $credential ) || ! preg_match( '/^[A-Za-z0-9]{3,128}\/' . preg_quote( $scope, '/' ) . '$/D', $credential ) || ( isset( $query['X-Amz-Security-Token'] ) && '' === $query['X-Amz-Security-Token'] ) ) {
				return false;
			}
		}
		$key = implode( '/', array_map( 'rawurlencode', explode( '/', $source['key'] ) ) );
		if ( 'cloudfront' === $provider ) {
			return ( $parts['host'] ?? null ) === ( $connection['config']['domain'] ?? null ) && ( $parts['path'] ?? null ) === '/' . $key;
		}
		$binding = array(
			'revision' => $connection['revision'],
			'root'     => $connection['root'],
		);
		$reply   = VWV_Remote::vwv_request( $provider, 'origin_descriptor', $source, $binding );
		$origin  = is_wp_error( $reply ) ? array() : ( $reply['data'] ?? array() );
		return ( $parts['host'] ?? null ) === ( $origin['host'] ?? null ) && ( $parts['path'] ?? null ) === ( $origin['path'] ?? '' ) . '/' . $key;
	}

	/**
	 * Verify that the signed CDN currently serves the exact acknowledged object.
	 *
	 * @param string $url Request-local signed CDN URL, never persisted.
	 * @param int    $size Exact native size.
	 * @param string $etag Actual acknowledged object ETag.
	 * @return true|WP_Error Verified header identity or fallback reason.
	 */
	private static function vwv_signed_probe( string $url, int $size, string $etag ): true|WP_Error {
		$response = wp_safe_remote_request(
			$url,
			array(
				'method'              => 'HEAD',
				'timeout'             => 10,
				'redirection'         => 0,
				'sslverify'           => true,
				'limit_response_size' => 1,
				'decompress'          => false,
				'cookies'             => array(),
			)
		);
		if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) || wp_remote_retrieve_header( $response, 'content-length' ) !== (string) $size || wp_remote_retrieve_header( $response, 'etag' ) !== $etag || 'application/octet-stream' !== wp_remote_retrieve_header( $response, 'content-type' ) || ! str_starts_with( (string) wp_remote_retrieve_header( $response, 'content-disposition' ), 'attachment;' ) ) {
			return self::vwv_error( 'signed_origin' );
		}
		return true;
	}

	/**
	 * Bind cache maintenance to one current native acknowledged member.
	 *
	 * @param array $operation Exact current native operation.
	 * @param array $facts Existing authenticated manager or claimed Jobs facts.
	 * @param array $state Current authoritative state.
	 * @param int   $subject Actual saved manager service subject.
	 * @return array|WP_Error Exact immutable invalidation authority.
	 */
	private static function vwv_invalidation_authority( array $operation, array $facts, array $state, int $subject ): array|WP_Error {
		$target = $operation['target'] ?? array();
		$file   = $target['file'] ?? null;
		if ( 'cloudfront' !== $operation['provider'] || ! is_int( $file ) || 1 > $file || ! is_string( $target['version'] ?? '' ) || ! is_string( $target['member'] ?? '' ) ) {
			return self::vwv_error( 'invalidation_target' );
		}
		$connection = self::vwv_signed_connection( $state, 'cloudfront' );
		$record     = VWV_Store::vwv_record( $file );
		$identity   = VWV_File_Runtime::vwv_identity( $file, $target['version'] ?? '', $target['member'] ?? '' );
		$origin     = is_wp_error( $connection ) ? '' : ( $connection['config']['origin_provider'] ?? '' );
		$stored     = self::vwv_signed_connection( $state, $origin );
		if ( is_wp_error( $connection ) || is_wp_error( $record ) || is_wp_error( $identity ) || is_wp_error( $stored ) || 'read_only' === $connection['config']['mode'] || 'protected' !== $record['status'] || true !== VWV_Policy::vwv_visible( $file, $subject ) ) {
			return self::vwv_error( 'invalidation_permission' );
		}
		$mapping = self::vwv_signed_object( $state, $origin, $stored, $record, $identity );
		if ( is_wp_error( $mapping ) ) {
			return $mapping;
		}
		$binding = array(
			'revision' => $stored['revision'],
			'root'     => $stored['root'],
		);
		$paths   = array( '/' . $mapping['source']['key'] );
		$digest  = hash( 'sha256', wp_json_encode( $mapping ) );
		if ( isset( $target['expected_current'] ) && ( $target['expected_current'] !== $record['current'] || ( $target['expected_manifest_sha256'] ?? null ) !== hash( 'sha256', wp_json_encode( $record ) ) || ( $target['origin_binding'] ?? null ) !== $binding || ( $target['object_sha256'] ?? null ) !== $digest || ( $target['paths'] ?? null ) !== $paths ) ) {
			return self::vwv_error( 'invalidation_changed' );
		}
		if ( isset( $facts['type'] ) ) {
			$source     = array( 'key' => $mapping['source']['key'] );
			$head       = VWV_Remote::vwv_request( $origin, 'head', $source, $binding );
			$data       = is_wp_error( $head ) ? array() : ( $head['data']['headers'] ?? array() );
			$descriptor = VWV_Remote::vwv_request( $origin, 'origin_descriptor', $source, $binding );
			if ( is_wp_error( $head ) || is_wp_error( $descriptor ) || ( $data['etag'] ?? null ) !== $mapping['object']['etag'] || ( $data['content-length'] ?? null ) !== (string) $identity['size'] ) {
				return self::vwv_error( 'invalidation_origin' );
			}
			$input = array_merge( $source, array( 'origin' => $descriptor['data'] ) );
			$proof = VWV_Remote::vwv_request( 'cloudfront', 'origin_proof', $input, $operation['binding'] );
			if ( is_wp_error( $proof ) || true !== ( $proof['data']['verified'] ?? null ) || is_wp_error( self::vwv_active( $operation, $facts ) ) ) {
				return self::vwv_error( 'invalidation_origin' );
			}
		}
		return array(
			'allowed'        => true,
			'actor'          => $subject,
			'owner'          => $record['owner'],
			'policy'         => VWV_Policy::vwv_defaults(),
			'context'        => array(),
			'input'          => array(),
			'paths'          => $paths,
			'origin_binding' => $binding,
			'object_sha256'  => $digest,
		);
	}
}
