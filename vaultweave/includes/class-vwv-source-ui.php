<?php
/**
 * Native source-management controls and trusted engine composition.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Renders manager-only controls without becoming source or job authority.
 *
 * @since 1.0.0
 */
final class VWV_Source_UI {

	/**
	 * Approved server catalog resolver.
	 *
	 * @var callable|null
	 */
	private static $vwv_catalog = null;

	/**
	 * Trusted scheduler and shared-settings composition.
	 *
	 * @var callable|null
	 */
	private static $vwv_queue = null;

	/**
	 * Unique component counter.
	 *
	 * @var int
	 */
	private static $vwv_instance = 0;

	/**
	 * Installs server-only callbacks, never browser-supplied configuration.
	 *
	 * @since 1.0.0
	 * @param callable $catalog Actual manager to approved root availability catalog.
	 * @param callable $queue Operation, actual actor and exact typed request bridge.
	 * @return void
	 */
	public static function vwv_set_bridge( callable $catalog, callable $queue ) {
		self::$vwv_catalog = $catalog;
		self::$vwv_queue   = $queue;
	}

	/**
	 * Registers dedicated request handlers and scoped assets.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_action( 'init', array( __CLASS__, 'vwv_assets' ) );
		add_action( 'admin_post_vwv_sources', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'admin_post_nopriv_vwv_sources', array( __CLASS__, 'vwv_handle' ) );
	}

	/**
	 * Registers source assets after native initialization permits localization.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_assets() {
		wp_register_style( 'vwv-sources', VWV_URL . 'assets/css/sources.css', array(), VWV_VERSION );
		wp_register_script( 'vwv-sources', VWV_URL . 'assets/js/sources.js', array(), VWV_VERSION, true );
		wp_localize_script(
			'vwv-sources',
			'vwvSources',
			array(
				'unavailable' => __( 'This source action is unavailable.', 'vaultweave' ),
				'progress'    => __( 'Current source progress is unavailable.', 'vaultweave' ),
			)
		);
	}

	/**
	 * Returns an actionable failure without private source details.
	 *
	 * @since 1.0.0
	 * @param string $code Failure reason.
	 * @return WP_Error
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_sources_' . $code, __( 'The source action could not be completed. Check source setup, current progress and permissions before retrying.', 'vaultweave' ) );
	}

	/**
	 * Requires the actual manager and a current native cookie session.
	 *
	 * @since 1.0.0
	 * @return int|WP_Error Actual manager.
	 */
	private static function vwv_actor() {
		$actor = get_current_user_id();
		if ( ! is_int( $actor ) || $actor < 1 || ! get_userdata( $actor ) || ! current_user_can( 'manage_vwv' ) || '' === wp_get_session_token() ) {
			return self::vwv_error( 'permission' );
		}
		return $actor;
	}

	/**
	 * Validates a canonical digest.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate.
	 * @param int   $length Hexadecimal length.
	 * @return bool
	 */
	private static function vwv_hex( $value, $length = 64 ) {
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{' . $length . '}$/D', $value );
	}

	/**
	 * Reads only fixed typed configuration, never repairing corrupted state.
	 *
	 * @since 1.0.0
	 * @param array $state Admission snapshot.
	 * @return array|WP_Error
	 */
	private static function vwv_state( array $state ) {
		$value = $state['sources'] ?? array(
			'schema'          => 1,
			'revision'        => 1,
			'roots'           => array(),
			'url_replacement' => false,
		);
		if ( ! is_array( $value ) || array_diff( array_keys( $value ), array( 'schema', 'revision', 'roots', 'url_replacement' ) ) || 1 !== ( $value['schema'] ?? null ) || ! is_int( $value['revision'] ?? null ) || $value['revision'] < 1 || $value['revision'] >= PHP_INT_MAX || ! is_bool( $value['url_replacement'] ?? null ) || ! is_array( $value['roots'] ?? null ) || count( $value['roots'] ) > 21 || strlen( wp_json_encode( $value ) ) > 65536 ) {
			return self::vwv_error( 'state' );
		}
		foreach ( $value['roots'] as $id => $root ) {
			if ( ! is_string( $id ) || ! preg_match( '/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/D', $id ) || ! is_array( $root ) || array_diff( array_keys( $root ), array( 'enabled', 'pull_enabled', 'interval', 'revision', 'definition' ) ) || ! is_bool( $root['enabled'] ?? null ) || ! is_bool( $root['pull_enabled'] ?? null ) || ! in_array( $root['interval'] ?? null, array( 3600, 86400 ), true ) || ! self::vwv_hex( $root['revision'] ?? null, 32 ) || ( $root['pull_enabled'] && ! $root['enabled'] ) ) {
				return self::vwv_error( 'state' );
			}
			if ( array_key_exists( 'definition', $root ) && ( 'media' === $id || ! self::vwv_definition_valid( $root['definition'] ) ) ) {
				return self::vwv_error( 'definition' );
			}
		}
		return $value;
	}

	/**
	 * Supplies private configuration for main's live trusted context resolvers.
	 *
	 * Values are choices only and do not attest mapping, authority or a schedule.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error
	 */
	public static function vwv_configuration() {
		$state = VWV_Admission::vwv_read();
		return is_wp_error( $state ) ? $state : self::vwv_state( $state );
	}

	/**
	 * Resolves availability descriptors without accepting filesystem authority.
	 *
	 * @since 1.0.0
	 * @param int $actor Actual manager.
	 * @return array|WP_Error
	 */
	private static function vwv_catalog( $actor ) {
		if ( ! is_callable( self::$vwv_catalog ) ) {
			return self::vwv_error( 'setup_required' );
		}
		try {
			$value = call_user_func( self::$vwv_catalog, $actor );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'setup_required' );
		}
		if ( ! is_array( $value ) || array_diff( array_keys( $value ), array( 'roots', 'automatic' ) ) || ! is_array( $value['roots'] ?? null ) || count( $value['roots'] ) > 21 || ! is_bool( $value['automatic'] ?? null ) ) {
			return self::vwv_error( 'catalog' );
		}
		foreach ( $value['roots'] as $id => $root ) {
			if ( ! is_string( $id ) || ! preg_match( '/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/D', $id ) || ! is_array( $root ) || array_diff( array_keys( $root ), array( 'label', 'revision', 'protection', 'imports', 'pull' ) ) || ! is_string( $root['label'] ?? null ) || '' === $root['label'] || strlen( $root['label'] ) > 160 || wp_check_invalid_utf8( $root['label'] ) !== $root['label'] || sanitize_text_field( $root['label'] ) !== $root['label'] || ! self::vwv_hex( $root['revision'] ?? null, 32 ) || ! is_bool( $root['protection'] ?? null ) || ! is_bool( $root['imports'] ?? null ) || ! is_bool( $root['pull'] ?? null ) ) {
				return self::vwv_error( 'catalog' );
			}
		}
		return $value;
	}

	/**
	 * Refuses configuration changes while actual effects are unresolved.
	 *
	 * This observes both namespaces in the same Admission candidate. External
	 * filesystem workers still require main's independent fencing protocol.
	 *
	 * @since 1.0.0
	 * @param array $state Exact CAS candidate.
	 * @return bool
	 */
	private static function vwv_quiet( array $state ) {
		if ( isset( $state['protection'] ) && ( ! is_array( $state['protection'] ) || ! isset( $state['protection']['lease'] ) || ! is_array( $state['protection']['lease'] ) || $state['protection']['lease'] ) ) {
			return false;
		}
		if ( isset( $state['protection'] ) ) {
			$value = $state['protection'];
			if ( 1 !== ( $value['schema'] ?? null ) || ! is_int( $value['revision'] ?? null ) || ! is_array( $value['entries'] ?? null ) || count( $value['entries'] ) > 512 ) {
				return false;
			}
			foreach ( $value['entries'] as $entry ) {
				if ( ! is_array( $entry ) || ! in_array( $entry['status'] ?? null, array( 'protected', 'unprotected' ), true ) ) {
					return false;
				}
			}
		}
		if ( isset( $state['imports'] ) ) {
			if ( ! is_array( $state['imports'] ) || ! is_array( $state['imports']['batches'] ?? null ) ) {
				return false;
			}
			if ( is_wp_error( VWV_Imports::vwv_capacity( $state ) ) ) {
				return false;
			}
			foreach ( $state['imports']['mappings'] as $mapping ) {
				if ( ! is_array( $mapping ) || ! in_array( $mapping['status'] ?? null, array( 'complete', 'review' ), true ) ) {
					return false;
				}
			}
			foreach ( $state['imports']['batches'] as $batch ) {
				if ( ! is_array( $batch ) || ! is_array( $batch['rows'] ?? null ) ) {
					return false;
				}
				foreach ( $batch['rows'] as $row ) {
					if ( ! is_array( $row ) || ! in_array( $row['status'] ?? null, array( 'complete', 'review', 'error' ), true ) ) {
						return false;
					}
				}
			}
		}
		return true;
	}

	/**
	 * Validates an explicit positive native identity list without coercion.
	 *
	 * @since 1.0.0
	 * @param mixed $ids Identities.
	 * @param int   $limit Maximum count.
	 * @return bool
	 */
	private static function vwv_ids( $ids, $limit ) {
		if ( ! is_array( $ids ) || ! array_is_list( $ids ) || ! $ids || count( $ids ) > $limit || count( array_unique( $ids, SORT_REGULAR ) ) !== count( $ids ) ) {
			return false;
		}
		foreach ( $ids as $id ) {
			if ( ! is_int( $id ) || $id < 1 ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Applies configuration choices after checking same-candidate pending effects.
	 *
	 * @since 1.0.0
	 * @param array $input Exact typed choices.
	 * @param array $catalog Trusted current availability.
	 * @return array|WP_Error
	 */
	private static function vwv_configure( array $input, array $catalog ) {
		$id = $input['root'] ?? '';
		if ( ! is_string( $id ) || ! isset( $catalog['roots'][ $id ] ) || ! is_bool( $input['enabled'] ?? null ) || ! is_bool( $input['pull_enabled'] ?? null ) || ! is_bool( $input['url_replacement'] ?? null ) || ! in_array( $input['interval'] ?? null, array( 3600, 86400 ), true ) || ! is_int( $input['revision'] ?? null ) || ( $input['pull_enabled'] && ( ! $input['enabled'] || ! $catalog['roots'][ $id ]['pull'] ) ) || ( $input['config'] ?? null ) !== $catalog['roots'][ $id ]['revision'] ) {
			return self::vwv_error( 'configuration' );
		}
		$actor   = get_current_user_id();
		$session = wp_get_session_token();
		$result  = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $input, $catalog, $id, $actor, $session ) {
				if ( get_current_user_id() !== $actor || ! current_user_can( 'manage_vwv' ) || wp_get_session_token() !== $session || '' === $session ) {
					return self::vwv_error( 'permission' );
				}
				$value = self::vwv_state( $candidate );
				if ( is_wp_error( $value ) || $value['revision'] !== $input['revision'] || ! self::vwv_quiet( $candidate ) ) {
					return self::vwv_error( 'outstanding_or_changed' );
				}
				$definition            = $value['roots'][ $id ]['definition'] ?? null;
				$value['roots'][ $id ] = array(
					'enabled'      => $input['enabled'],
					'pull_enabled' => $input['pull_enabled'],
					'interval'     => $input['interval'],
					'revision'     => $catalog['roots'][ $id ]['revision'],
				);
				if ( null !== $definition ) {
					$value['roots'][ $id ]['definition'] = $definition;
				}
				$value['url_replacement'] = $input['url_replacement'];
				++$value['revision'];
				$candidate['sources'] = $value;
				return is_wp_error( self::vwv_state( $candidate ) ) ? self::vwv_error( 'capacity' ) : $candidate;
			}
		);
		return is_wp_error( $result ) ? $result : array(
			'state'         => 'saved',
			'message'       => __( 'Source choices saved. Existing source boundaries remain in place. A pull schedule requires a verified background-operation receipt.', 'vaultweave' ),
			'configuration' => array( 'revision' => $result['sources']['revision'] ),
		);
	}

	/**
	 * Calls trusted shared composition and validates actual native receipts.
	 *
	 * @since 1.0.0
	 * @param string $operation Queue, schedule or automatic.
	 * @param int    $actor Actual manager.
	 * @param array  $request Exact validated request.
	 * @return array|WP_Error
	 */
	private static function vwv_bridge( $operation, $actor, array $request ) {
		if ( ! is_callable( self::$vwv_queue ) ) {
			return self::vwv_error( 'bridge_required' );
		}
		try {
			$receipt = call_user_func( self::$vwv_queue, $operation, $actor, $request );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'bridge_required' );
		}
		if ( get_current_user_id() !== $actor || is_wp_error( self::vwv_actor() ) ) {
			return self::vwv_error( 'permission' );
		}
		if ( is_wp_error( $receipt ) ) {
			return $receipt;
		}
		if ( 'automatic' === $operation ) {
			$settings = VWV_Store::vwv_settings();
			foreach ( $request as $key => $value ) {
				if ( ( $settings[ $key ] ?? null ) !== $value ) {
					return self::vwv_error( 'settings_unproved' );
				}
			}
			return array(
				'state'   => 'saved',
				'message' => __( 'Automatic protection choices saved.', 'vaultweave' ),
			);
		}
		if ( ! is_array( $receipt ) || ! is_int( $receipt['id'] ?? null ) || $receipt['id'] < 1 || ! is_string( $receipt['type'] ?? null ) || ! is_array( $receipt['payload'] ?? null ) || $receipt['payload'] !== $request || ! class_exists( 'VWV_Jobs' ) ) {
			return self::vwv_error( 'job_unproved' );
		}
		$status = VWV_Jobs::vwv_status( $receipt['id'], $receipt['type'], $request );
		if ( is_wp_error( $status ) || ! in_array( $status['status'] ?? null, array( 'pending', 'running', 'complete' ), true ) ) {
			return self::vwv_error( 'job_unproved' );
		}
		$scheduled = false;
		if ( 'schedule' === $operation ) {
			if ( 'running' === $status['status'] ) {
				return array(
					'state'   => 'running',
					'id'      => $receipt['id'],
					'status'  => 'running',
					'message' => __( 'The folder pull is marked as running. Check Scheduled jobs in Tools for updates.', 'vaultweave' ),
				);
			}
			if ( 'pending' !== $status['status'] ) {
				return self::vwv_error( 'schedule_unproved' );
			}
			$next = wp_next_scheduled( 'vwv_job_wake', array( $receipt['id'] ) );
			if ( ! is_int( $next ) || $next < time() - 60 ) {
				return self::vwv_error( 'schedule_unproved' );
			}
			$scheduled = true;
		}
		return array(
			'state'   => $scheduled ? 'scheduled' : ( 'complete' === $status['status'] ? 'complete' : 'queued' ),
			'id'      => $receipt['id'],
			'status'  => $status['status'],
			'message' => $scheduled ? __( 'The next folder pull is scheduled. Later runs require the current background executor to schedule its successor.', 'vaultweave' ) : __( 'The background operation has a verified durable receipt.', 'vaultweave' ),
		);
	}

	/**
	 * Executes one manager action through the existing native domain engines.
	 *
	 * Submitted selectors are choices, never root, mapping or worker authority.
	 *
	 * @since 1.0.0
	 * @param string $operation Fixed action name.
	 * @param array  $input Strict typed action data and native nonce.
	 * @return array|WP_Error
	 */
	public static function vwv_submit( $operation, array $input ) {
		$actor = self::vwv_actor();
		if ( is_wp_error( $actor ) || ! is_string( $operation ) || ! is_string( $input['nonce'] ?? null ) || ! wp_verify_nonce( $input['nonce'] ?? '', 'vwv_sources_' . $operation ) ) {
			return self::vwv_error( 'permission' );
		}
		$allowed = array( 'nonce', 'root', 'config', 'revision', 'enabled', 'pull_enabled', 'url_replacement', 'interval', 'ids', 'paths', 'batch', 'claim', 'format', 'bytes', 'auto_protect', 'auto_types', 'auto_roles', 'label', 'anchor', 'relative', 'row_index', 'operation_id', 'mapping', 'configuration', 'review_digest', 'media_filter', 'media_action' );
		if ( array_diff( array_keys( $input ), $allowed ) || ( 'media_bulk' !== $operation && array_intersect( array_keys( $input ), array( 'media_filter', 'media_action' ) ) ) || ! class_exists( 'VWV_Protection' ) || ! class_exists( 'VWV_Imports' ) ) {
			return self::vwv_error( 'input' );
		}
		if ( 'enroll' === $operation ) {
			return self::vwv_enroll( $actor, $input );
		}
		$format = $input['format'] ?? 'json';
		if ( ! in_array( $format, array( 'json', 'xml', 'csv' ), true ) ) {
			return self::vwv_error( 'format' );
		}
		if ( 'sample' === $operation || 'export' === $operation ) {
			if ( 'export' === $operation && ! self::vwv_ids( $input['ids'] ?? null, 100 ) ) {
				return self::vwv_error( 'selection' );
			}
			return 'sample' === $operation ? VWV_Imports::vwv_sample( $format ) : VWV_Imports::vwv_export( $input['ids'], $actor, $format );
		}
		if ( 'prune' === $operation ) {
			return VWV_Imports::vwv_prune( $actor, 20 );
		}
		if ( 'recover' === $operation ) {
			if ( ! self::vwv_hex( $input['claim'] ?? null ) || ! is_int( $input['revision'] ?? null ) ) {
				return self::vwv_error( 'recovery' );
			}
			return VWV_Protection::vwv_recover( $input['claim'], $input['revision'], $actor );
		}
		$catalog = self::vwv_catalog( $actor );
		if ( is_wp_error( $catalog ) ) {
			return $catalog;
		}
		if ( 'automatic' === $operation ) {
			if ( ! $catalog['automatic'] || ! is_bool( $input['auto_protect'] ?? null ) || ! is_array( $input['auto_types'] ?? null ) || ! array_is_list( $input['auto_types'] ) || count( $input['auto_types'] ) > 50 || ! is_array( $input['auto_roles'] ?? null ) || ! array_is_list( $input['auto_roles'] ) || count( $input['auto_roles'] ) > 30 ) {
				return self::vwv_error( 'automatic' );
			}
			$extensions = array_map( 'trim', explode( ',', VWV_Store::vwv_settings()['allowed_extensions'] ) );
			$roles      = wp_roles()->roles;
			foreach ( $input['auto_types'] as $type ) {
				if ( ! is_string( $type ) || ! in_array( $type, $extensions, true ) ) {
					return self::vwv_error( 'automatic_type' );
				}
			}
			foreach ( $input['auto_roles'] as $role ) {
				if ( ! is_string( $role ) || ! isset( $roles[ $role ] ) ) {
					return self::vwv_error( 'automatic_role' );
				}
			}
			return self::vwv_bridge( 'automatic', $actor, array_intersect_key( $input, array_flip( array( 'auto_protect', 'auto_types', 'auto_roles' ) ) ) );
		}
		if ( 'configure' === $operation ) {
			return self::vwv_configure( $input, $catalog );
		}
		$id     = $input['root'] ?? '';
		$config = self::vwv_configuration();
		$root   = is_string( $id ) && ! is_wp_error( $config ) ? ( $config['roots'][ $id ] ?? null ) : null;
		if ( ! is_string( $id ) || ! isset( $catalog['roots'][ $id ] ) || ! is_array( $root ) || ! $root['enabled'] || $root['revision'] !== $catalog['roots'][ $id ]['revision'] || ( $input['config'] ?? null ) !== $root['revision'] ) {
			return self::vwv_error( 'root_changed_or_disabled' );
		}
		if ( 'review_import' === $operation ) {
			$keys = array( 'nonce', 'root', 'config', 'batch', 'row_index', 'operation_id', 'claim', 'mapping', 'configuration', 'review_digest' );
			if ( ! current_user_can( 'manage_vwv' ) || array_diff( array_keys( $input ), $keys ) || ! self::vwv_hex( $input['batch'] ?? null ) || ! is_int( $input['row_index'] ?? null ) || ! self::vwv_hex( $input['operation_id'] ?? null ) || ! self::vwv_hex( $input['claim'] ?? null ) || ! self::vwv_hex( $input['mapping'] ?? null ) || ! is_int( $input['configuration'] ?? null ) || ! self::vwv_hex( $input['review_digest'] ?? null ) ) {
				return self::vwv_error( 'recovery_review' );
			}
			$review_selection = array(
				'operation'     => $input['operation_id'],
				'claim'         => $input['claim'],
				'mapping'       => $input['mapping'],
				'configuration' => $input['configuration'],
				'review_digest' => $input['review_digest'],
			);
		}
		if ( 'protect_root' === $operation && $catalog['roots'][ $id ]['protection'] && is_array( $input['paths'] ?? array() ) ) {
			return VWV_Protection::vwv_root( $id, $actor, $input['paths'] ?? array() );
		}
		if ( 'media_bulk' === $operation ) {
			if ( 'media' !== $id || array_diff( array_keys( $input ), array( 'nonce', 'root', 'config', 'ids', 'media_filter', 'media_action' ) ) || ! self::vwv_ids( $input['ids'] ?? null, 10 ) || ! in_array( $input['media_action'] ?? null, array( 'protect_media', 'unprotect_media' ), true ) || ! is_array( $input['media_filter'] ?? null ) ) {
				return self::vwv_error( 'selection' );
			}
			$query = self::vwv_media_query( $input['media_filter'] );
			if ( is_wp_error( $query ) || array_diff( $input['ids'], wp_list_pluck( $query->posts, 'ID' ) ) ) {
				return self::vwv_error( 'selection' );
			}
			return VWV_Protection::vwv_bulk( $input['ids'], $actor, 'protect_media' === $input['media_action'] );
		}
		if ( in_array( $operation, array( 'protect_media', 'unprotect_media' ), true ) && 'media' === $id && self::vwv_ids( $input['ids'] ?? null, 10 ) ) {
			return VWV_Protection::vwv_bulk( $input['ids'], $actor, 'protect_media' === $operation );
		}
		if ( 'status' === $operation ) {
			return VWV_Protection::vwv_status( $id, $actor );
		}
		if ( 'import' === $operation && $catalog['roots'][ $id ]['imports'] && is_string( $input['bytes'] ?? null ) && strlen( $input['bytes'] ) <= 4194304 ) {
			$document = VWV_Imports::vwv_parse( $format, $input['bytes'] );
			return is_wp_error( $document ) ? $document : VWV_Imports::vwv_prepare( $document, $actor, $id );
		}
		if ( 'pull' === $operation && $catalog['roots'][ $id ]['pull'] ) {
			return VWV_Imports::vwv_pull( $id, $actor );
		}
		if ( in_array( $operation, array( 'step', 'import_status', 'protect_step', 'queue', 'review_import' ), true ) ) {
			$snapshot = VWV_Admission::vwv_read();
			$batch_id = $input['batch'] ?? null;
			$batch    = is_string( $batch_id ) && ! is_wp_error( $snapshot ) ? ( $snapshot['imports']['batches'][ $batch_id ] ?? null ) : null;
			if ( ! is_array( $batch ) || ( $batch['root'] ?? null ) !== $id || ( $batch['actor'] ?? null ) !== $actor ) {
				return self::vwv_error( 'batch_scope' );
			}
		}
		$engine = 'imports';
		if ( isset( $batch_id ) && is_array( $snapshot ?? null ) ) {
			foreach ( $snapshot['protection']['entries'] ?? array() as $entry ) {
				if ( is_array( $entry ) && is_array( $entry['batches'] ?? null ) && in_array( $batch_id, $entry['batches'], true ) ) {
					$engine = 'protection';
				}
			}
		}
		if ( in_array( $operation, array( 'step', 'import_status', 'protect_step', 'review_import' ), true ) && self::vwv_hex( $input['batch'] ?? null ) ) {
			if ( 'import_status' === $operation ) {
				return VWV_Imports::vwv_status( $input['batch'], $actor );
			}
			if ( 'review_import' === $operation && 'protection' !== $engine ) {
				return self::vwv_error( 'recovery_fence' );
			}
			$automatic = ! empty( $snapshot['file_services']['encryption'] ) && ! empty( $snapshot['file_services']['auto_encrypt'] );
			$before    = array();
			$precheck  = true;
			if ( $automatic ) {
				foreach ( $batch['rows'] as $row ) {
					$mapping = $snapshot['imports']['mappings'][ $row['mapping'] ] ?? null;
					if ( ! is_array( $mapping ) || 'complete' !== ( $mapping['status'] ?? null ) || ! is_int( $mapping['file'] ?? null ) || $mapping['file'] < 1 ) {
						continue;
					}
					$previous = VWV_Store::vwv_record( $mapping['file'] );
					if ( ! is_array( $previous ) || 'protected' !== ( $previous['status'] ?? null ) ) {
						$precheck = false;
						continue;
					}
					foreach ( $previous['versions'] as $version => $entry ) {
						foreach ( $entry['members'] as $member ) {
							$before[ $mapping['file'] ][ $version . ':' . $member['id'] ] = true;
						}
					}
				}
			}
			$protected = 'protect_step' === $operation || 'protection' === $engine;
			$result    = 'review_import' === $operation ? VWV_Imports::vwv_review_interrupted( $input['batch'], $input['row_index'], $actor, $review_selection ) : ( $protected ? VWV_Protection::vwv_step( $input['batch'], $actor, 10 ) : VWV_Imports::vwv_step( $input['batch'], $actor, 10 ) );
			if ( is_wp_error( $result ) || ! $automatic ) {
				return $result;
			}
			// The original outer step has completed its terminal fence and release.
			$after      = VWV_Admission::vwv_read();
			$completed  = is_array( $after ) ? ( $after['imports']['batches'][ $batch_id ] ?? null ) : null;
			$selections = array();
			$seen       = array();
			$count      = 0;
			if ( ! $precheck || ! is_array( $completed ) || ( $completed['root'] ?? null ) !== $id || ( $completed['actor'] ?? null ) !== $actor || ! is_array( $completed['rows'] ?? null ) ) {
				return new WP_Error( 'vwv_automatic_encryption_review', __( 'The Source step was saved. Automatic encryption needs review; do not repeat the publication.', 'vaultweave' ) );
			}
			foreach ( $completed['rows'] as $index => $row ) {
				$previous = $batch['rows'][ $index ] ?? null;
				if ( 'complete' !== ( $row['status'] ?? null ) || 'complete' === ( $previous['status'] ?? null ) || 'package' === ( $row['row']['kind'] ?? null ) ) {
					continue;
				}
				if ( ! is_array( $previous ) || ( $row['operation'] ?? null ) !== ( $previous['operation'] ?? null ) || ( $row['mapping'] ?? null ) !== ( $previous['mapping'] ?? null ) ) {
					return new WP_Error( 'vwv_automatic_encryption_review', __( 'The Source step was saved. Automatic encryption needs review; do not repeat the publication.', 'vaultweave' ) );
				}
				$publication = VWV_Imports::vwv_storage_publication( $batch_id, $index, $row['operation'], $row['claim'], $row['file'] );
				$native      = $protected ? VWV_Protection::vwv_storage_publication( $batch_id, $actor, $row['file'] ) : null;
				if ( is_wp_error( $publication ) || is_wp_error( $native ) ) {
					return new WP_Error( 'vwv_automatic_encryption_review', __( 'The Source step was saved. Automatic encryption needs review; do not repeat the publication.', 'vaultweave' ), array( 'file' => $row['file'] ) );
				}
				foreach ( $publication['members'] as $member ) {
					$tuple = array(
						'version' => $member['version'],
						'member'  => $member['member'],
					);
					$key   = $member['version'] . ':' . $member['member'];
					if ( isset( $before[ $row['file'] ][ $key ] ) || isset( $seen[ $row['file'] ][ $key ] ) ) {
						continue;
					}
					if ( $protected && ! in_array(
						array(
							'file'    => $row['file'],
							'version' => $member['version'],
							'member'  => $member['member'],
							'sha256'  => $member['sha256'],
							'size'    => $member['size'],
						),
						$native['maps'],
						true
					) ) {
						return new WP_Error( 'vwv_automatic_encryption_review', __( 'The Source step was saved. Automatic encryption needs review; do not repeat the publication.', 'vaultweave' ), array( 'file' => $row['file'] ) );
					}
					if ( ++$count > 100 ) {
						return new WP_Error( 'vwv_automatic_encryption_review', __( 'The Source step was saved. Automatic encryption exceeds the member limit and needs review.', 'vaultweave' ) );
					}
					$seen[ $row['file'] ][ $key ] = true;
					$selections[ $row['file'] ][] = $tuple;
				}
			}
			foreach ( $selections as $file => $selection ) {
				$encrypted = VWV_File_Runtime::vwv_automatic( $file, $selection );
				if ( is_wp_error( $encrypted ) ) {
					return new WP_Error( 'vwv_automatic_encryption_review', __( 'The Source step was saved. Automatic encryption needs review; do not repeat the publication.', 'vaultweave' ), array( 'file' => $file ) );
				}
			}
			return $result;
		}
		if ( in_array( $operation, array( 'queue', 'schedule' ), true ) && ( 'queue' === $operation || ( $root['pull_enabled'] && $catalog['roots'][ $id ]['pull'] ) ) ) {
			if ( 'queue' === $operation && ! self::vwv_hex( $input['batch'] ?? null ) ) {
				return self::vwv_error( 'batch' );
			}
			return self::vwv_bridge(
				$operation,
				$actor,
				array(
					'actor'         => $actor,
					'root'          => $id,
					'revision'      => $root['revision'],
					'configuration' => $config['revision'],
					'interval'      => $root['interval'],
					'batch'         => $input['batch'] ?? '',
					'engine'        => 'schedule' === $operation ? 'imports' : $engine,
				)
			);
		}
		return self::vwv_error( 'operation' );
	}

	/**
	 * Returns the exact renderer allowlist for parent admin composition.
	 *
	 * @since 1.0.0
	 * @return array
	 */
	public static function vwv_allowed_html() {
		$attributes = array(
			'class'                => true,
			'id'                   => true,
			'role'                 => true,
			'aria-label'           => true,
			'aria-live'            => true,
			'aria-describedby'     => true,
			'data-vwv-source-view' => true,
		);
		$html       = array();
		foreach ( array( 'section', 'div', 'h2', 'h3', 'p', 'ul', 'li', 'strong', 'span', 'pre', 'code', 'table', 'thead', 'tbody', 'tr', 'th', 'td', 'fieldset', 'legend' ) as $tag ) {
			$html[ $tag ] = $attributes;
		}
		$html['form']     = $attributes + array(
			'method'               => true,
			'action'               => true,
			'enctype'              => true,
			'data-vwv-source-form' => true,
		);
		$html['input']    = $attributes + array(
			'type'      => true,
			'name'      => true,
			'value'     => true,
			'checked'   => true,
			'required'  => true,
			'accept'    => true,
			'min'       => true,
			'max'       => true,
			'maxlength' => true,
		);
		$html['label']    = $attributes + array( 'for' => true );
		$html['select']   = $attributes + array(
			'name'     => true,
			'required' => true,
		);
		$html['option']   = array(
			'value'    => true,
			'selected' => true,
		);
		$html['textarea'] = $attributes + array(
			'name'      => true,
			'rows'      => true,
			'maxlength' => true,
		);
		$html['button']   = $attributes + array(
			'type'     => true,
			'disabled' => true,
		);
		$html['a']        = $attributes + array(
			'href'         => true,
			'aria-current' => true,
		);
		return $html;
	}

	/**
	 * Creates one safe typed form with a real connected native handler.
	 *
	 * @since 1.0.0
	 * @param string $operation Fixed operation.
	 * @param array  $hidden Server-derived fields.
	 * @param string $fields Authored escaped control markup.
	 * @param string $label Button text.
	 * @return string
	 */
	private static function vwv_form( $operation, array $hidden, $fields, $label ) {
		$html = '<form method="post" enctype="multipart/form-data" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-vwv-source-form="1"><input type="hidden" name="action" value="vwv_sources"><input type="hidden" name="vwv_operation" value="' . esc_attr( $operation ) . '"><input type="hidden" name="_vwv_nonce" value="' . esc_attr( wp_create_nonce( 'vwv_sources_' . $operation ) ) . '">';
		foreach ( $hidden as $key => $value ) {
			$html .= '<input type="hidden" name="vwv_' . esc_attr( $key ) . '" value="' . esc_attr( (string) $value ) . '">';
		}
		return $html . $fields . '<button type="submit">' . esc_html( $label ) . '</button><p class="vwv-source-feedback" role="status" aria-live="polite"></p></form>';
	}

	/**
	 * Creates a format choice for the fixed entity-transfer formats.
	 *
	 * @since 1.0.0
	 * @param string $id Unique native label target.
	 * @return string
	 */
	private static function vwv_formats( $id ) {
		return '<label for="' . esc_attr( $id ) . '">' . esc_html__( 'Format', 'vaultweave' ) . '</label><select id="' . esc_attr( $id ) . '" name="vwv_format"><option value="json">JSON</option><option value="xml">XML</option><option value="csv">CSV</option></select>';
	}

	/**
	 * Renders sources, Media Library controls and separate entity transfer.
	 *
	 * Parent keeps the existing admin shell and navigation. No GET mutation occurs.
	 *
	 * @since 1.0.0
	 * @param string $view sources, media or transfer.
	 * @return string Safe manager-only markup.
	 */
	public static function vwv_render( $view = 'sources' ) {
		$actor = self::vwv_actor();
		if ( is_wp_error( $actor ) || ! in_array( $view, array( 'sources', 'media', 'transfer' ), true ) ) {
			return '<p class="vwv-sources">' . esc_html__( 'Sign in with file-management permission to manage sources.', 'vaultweave' ) . '</p>';
		}
		wp_enqueue_style( 'vwv-sources' );
		wp_enqueue_script( 'vwv-sources' );
		nocache_headers();
		$catalog  = self::vwv_catalog( $actor );
		$config   = self::vwv_configuration();
		$instance = 'vwv-source-' . ( ++self::$vwv_instance ) . '-' . wp_generate_password( 8, false, false );
		$html     = '<section class="vwv-sources" id="' . esc_attr( $instance ) . '" data-vwv-source-view="' . esc_attr( $view ) . '"><h2>' . esc_html__( 'Sources and file transfer', 'vaultweave' ) . '</h2>';
		if ( is_wp_error( $catalog ) || is_wp_error( $config ) ) {
			return $html . '<p role="status">' . esc_html__( 'Source setup is unavailable. An administrator must configure trusted local roots and verify their server boundaries before protection or folder imports can run.', 'vaultweave' ) . '</p></section>';
		}
		$html .= '<p>' . esc_html__( 'A configured source is not proof of protection. Progress below comes from the native protection and import receipts. Originals remain in their source directories.', 'vaultweave' ) . '</p>';
		if ( 'sources' === $view && class_exists( 'VWV_Source_Native' ) ) {
			$html .= self::vwv_enrollment_html( $config['revision'], $instance );
		}
		if ( 'media' === $view ) {
			$html .= self::vwv_media_html( $catalog, $config, $instance );
		} else {
			foreach ( $catalog['roots'] as $id => $root ) {
				$choice = $config['roots'][ $id ] ?? array(
					'enabled'      => false,
					'pull_enabled' => false,
					'interval'     => 86400,
					'revision'     => $root['revision'],
				);
				$hidden = array(
					'root'   => $id,
					'config' => $root['revision'],
				);
				$html  .= '<section class="vwv-source-panel"><h3>' . esc_html( $root['label'] ) . '</h3>';
				$fields = '<label><input type="checkbox" name="vwv_enabled" value="1"' . checked( $choice['enabled'], true, false ) . '> ' . esc_html__( 'Enable this approved source', 'vaultweave' ) . '</label><label><input type="checkbox" name="vwv_pull_enabled" value="1"' . checked( $choice['pull_enabled'], true, false ) . '> ' . esc_html__( 'Request scheduled additive folder pulls', 'vaultweave' ) . '</label><label for="' . esc_attr( $instance . $id . '-interval' ) . '">' . esc_html__( 'Pull interval', 'vaultweave' ) . '</label><select name="vwv_interval" id="' . esc_attr( $instance . $id . '-interval' ) . '"><option value="86400"' . selected( $choice['interval'], 86400, false ) . '>' . esc_html__( 'Daily', 'vaultweave' ) . '</option><option value="3600"' . selected( $choice['interval'], 3600, false ) . '>' . esc_html__( 'Hourly', 'vaultweave' ) . '</option></select><label><input type="checkbox" name="vwv_url_replacement" value="1"' . checked( $config['url_replacement'], true, false ) . '> ' . esc_html__( 'Replace recognized protected URLs in rendered content', 'vaultweave' ) . '</label>';
				$html  .= self::vwv_form( 'configure', $hidden + array( 'revision' => $config['revision'] ), $fields, __( 'Save source choices', 'vaultweave' ) );
				if ( $choice['enabled'] && $choice['revision'] === $root['revision'] ) {
					if ( 'transfer' === $view ) {
						$html .= self::vwv_transfer_html( $hidden, $instance . $id );
					} else {
						if ( $root['protection'] && 'media' !== $id ) {
							$html .= self::vwv_form( 'protect_root', $hidden, '<p>' . esc_html__( 'Protect up to 100 supported files in this approved directory. The server boundary is checked before private import.', 'vaultweave' ) . '</p>', __( 'Protect directory files', 'vaultweave' ) );
						}
						if ( $root['pull'] ) {
							$html .= self::vwv_form( 'pull', $hidden, '<p>' . esc_html__( 'Prepare the next additive import batch. Changed existing paths require review; preparation does not publish files.', 'vaultweave' ) . '</p>', __( 'Prepare folder pull', 'vaultweave' ) );
							if ( $choice['pull_enabled'] ) {
								$html .= self::vwv_form( 'schedule', $hidden, '', __( 'Schedule next folder pull', 'vaultweave' ) );
							}
						}
					}
					if ( 'media' === $id ) {
						$html .= '<p><a href="' . esc_url(
							add_query_arg(
								array(
									'page'            => 'vwv-files',
									'vwv_source_view' => 'media',
								),
								admin_url( 'admin.php' )
							)
						) . '">' . esc_html__( 'Manage Media Library protection', 'vaultweave' ) . '</a></p>';
					} else {
						$html .= self::vwv_form( 'status', $hidden, '', __( 'Check source protection', 'vaultweave' ) );
					}
					$html .= self::vwv_progress_html( $id, $hidden );
				} else {
					$html .= '<p>' . esc_html__( 'This source is disabled or its server configuration changed. Review and save its current choices before running an operation.', 'vaultweave' ) . '</p>';
				}
				$html .= '</section>';
			}
		}
		if ( 'transfer' === $view ) {
			$html .= self::vwv_form( 'export', array(), self::vwv_formats( $instance . '-export' ) . '<label for="' . esc_attr( $instance . '-ids' ) . '">' . esc_html__( 'File IDs to export', 'vaultweave' ) . '</label><input id="' . esc_attr( $instance . '-ids' ) . '" name="vwv_ids" type="text" maxlength="1200" required><p>' . esc_html__( 'Enter up to 100 distinct file IDs separated by commas. Export rechecks current management and byte access; credentials and password secrets are excluded.', 'vaultweave' ) . '</p>', __( 'Download file metadata', 'vaultweave' ) );
			$html .= self::vwv_form( 'sample', array(), self::vwv_formats( $instance . '-sample' ), __( 'Download sample format', 'vaultweave' ) );
		}
		$html .= self::vwv_form( 'prune', array(), '<p>' . esc_html__( 'Remove only old terminal import receipts under the existing retention setting. Pending or uncertain work, source mappings, reviewed recovery history and source bytes are preserved. Zero retention days keeps receipts.', 'vaultweave' ) . '</p>', __( 'Clean old import receipts', 'vaultweave' ) );
		return wp_kses( $html . '</section>', self::vwv_allowed_html() );
	}

	/**
	 * Renders actual bounded native Media Library filters and bulk controls.
	 *
	 * @since 1.0.0
	 * @param array  $catalog Trusted availability.
	 * @param array  $config Current choices.
	 * @param string $instance Unique component ID.
	 * @return string
	 */
	private static function vwv_media_html( array $catalog, array $config, $instance ) {
		$settings = VWV_Store::vwv_settings();
		$html     = '<h3>' . esc_html__( 'New uploads and Media Library protection', 'vaultweave' ) . '</h3>';
		if ( $catalog['automatic'] ) {
			$fields = '<label><input type="checkbox" name="vwv_auto_protect" value="1"' . checked( $settings['auto_protect'], true, false ) . '> ' . esc_html__( 'Automatically protect matching new uploads', 'vaultweave' ) . '</label><label for="' . esc_attr( $instance . '-types' ) . '">' . esc_html__( 'File extensions, separated by commas', 'vaultweave' ) . '</label><input type="text" id="' . esc_attr( $instance . '-types' ) . '" name="vwv_auto_types" value="' . esc_attr( implode( ',', $settings['auto_types'] ) ) . '" maxlength="500"><label for="' . esc_attr( $instance . '-roles' ) . '">' . esc_html__( 'Uploader roles, separated by commas', 'vaultweave' ) . '</label><input type="text" id="' . esc_attr( $instance . '-roles' ) . '" name="vwv_auto_roles" value="' . esc_attr( implode( ',', $settings['auto_roles'] ) ) . '" maxlength="1000"><p>' . esc_html__( 'Only matching new uploads are selected. Existing files and excluded types or roles remain unchanged.', 'vaultweave' ) . '</p>';
			$html  .= self::vwv_form( 'automatic', array(), $fields, __( 'Save automatic protection', 'vaultweave' ) );
		} else {
			$html .= '<p>' . esc_html__( 'Automatic-protection settings are unavailable until the shared settings controller is connected.', 'vaultweave' ) . '</p>';
		}
		if ( ! isset( $catalog['roots']['media'], $config['roots']['media'] ) || ! $config['roots']['media']['enabled'] || $catalog['roots']['media']['revision'] !== $config['roots']['media']['revision'] ) {
			return $html . '<p>' . esc_html__( 'Enable the approved Media Library source before running bulk protection.', 'vaultweave' ) . '</p>';
		}
		$hidden = array(
			'root'   => 'media',
			'config' => $catalog['roots']['media']['revision'],
		);
		$html  .= self::vwv_media_list( $hidden, $instance );
		$html  .= '<p>' . esc_html__( 'Or enter up to 10 attachment IDs directly. Results show progress and errors for each attachment. Unprotect requires server support for restoring originals.', 'vaultweave' ) . '</p>';
		foreach ( array(
			'protect_media'   => __( 'Protect selected media', 'vaultweave' ),
			'unprotect_media' => __( 'Unprotect selected media', 'vaultweave' ),
		) as $operation => $label ) {
			$html .= self::vwv_form( $operation, $hidden, '<label for="' . esc_attr( $instance . $operation ) . '">' . esc_html__( 'Attachment IDs, separated by commas', 'vaultweave' ) . '</label><input type="text" name="vwv_ids" id="' . esc_attr( $instance . $operation ) . '" maxlength="120" required>', $label );
		}
		$html .= self::vwv_progress_html( 'media', $hidden );
		return $html;
	}

	/**
	 * Reads a sanitized non-mutating filter without treating it as authority.
	 *
	 * @since 1.0.0
	 * @param string $name Fixed query field.
	 * @return string
	 */
	private static function vwv_query( $name ) {
		$value = filter_input( INPUT_GET, $name, FILTER_UNSAFE_RAW );
		return is_string( $value ) ? sanitize_text_field( $value ) : '';
	}

	/**
	 * Decodes the sanitized native checkbox form without flattening selections.
	 *
	 * @since 1.0.0
	 * @param array $raw Unslashed, sanitized checkbox and filter fields.
	 * @return array|WP_Error Typed bounded selection, or an input error.
	 */
	private static function vwv_media_input( array $raw ) {
		if ( 6 !== count( $raw ) || array_diff( array_keys( $raw ), array( 'ids', 'media_action', 'media_mime', 'media_status', 'media_page', 'media_owner' ) ) || ! is_array( $raw['ids'] ?? null ) || ! array_is_list( $raw['ids'] ) || ! $raw['ids'] || count( $raw['ids'] ) > 10 || ! in_array( $raw['media_action'] ?? null, array( 'protect_media', 'unprotect_media' ), true ) ) {
			return self::vwv_error( 'selection' );
		}
		$ids = array();
		foreach ( $raw['ids'] as $value ) {
			if ( ! is_string( $value ) || ! preg_match( '/^[1-9][0-9]{0,9}$/D', $value ) ) {
				return self::vwv_error( 'selection' );
			}
			$ids[] = (int) $value;
		}
		foreach ( array( 'media_page', 'media_owner' ) as $key ) {
			if ( ! is_string( $raw[ $key ] ?? null ) || ! preg_match( '/^(?:0|[1-9][0-9]{0,9})$/D', $raw[ $key ] ) ) {
				return self::vwv_error( 'selection' );
			}
		}
		if ( ! self::vwv_ids( $ids, 10 ) || ! is_string( $raw['media_mime'] ?? null ) || ! is_string( $raw['media_status'] ?? null ) ) {
			return self::vwv_error( 'selection' );
		}
		return array(
			'ids'          => $ids,
			'media_action' => $raw['media_action'],
			'media_filter' => array(
				'mime'   => $raw['media_mime'],
				'status' => $raw['media_status'],
				'page'   => (int) $raw['media_page'],
				'owner'  => (int) $raw['media_owner'],
			),
		);
	}

	/**
	 * Queries the same canonical ten-row Media page for display and selection.
	 *
	 * Saved receipt status is a filter, never proof of protection or authority.
	 *
	 * @since 1.0.0
	 * @param array $selection Exact MIME, saved status, page and uploader filters.
	 * @return WP_Query|WP_Error Current page, or unavailable/invalid filters.
	 */
	private static function vwv_media_query( array $selection ) {
		if ( 4 !== count( $selection ) || array_diff( array_keys( $selection ), array( 'mime', 'status', 'page', 'owner' ) ) || ! in_array( $selection['mime'] ?? null, array( '', 'image', 'application/pdf', 'text/plain' ), true ) || ! in_array( $selection['status'] ?? null, array( 'all', 'protected', 'unprotected' ), true ) || ! is_int( $selection['page'] ?? null ) || $selection['page'] < 1 || $selection['page'] > 10000 || ! is_int( $selection['owner'] ?? null ) || $selection['owner'] < 0 || ( $selection['owner'] && ! get_userdata( $selection['owner'] ) ) ) {
			return new WP_Error( 'vwv_sources_media_filter', __( 'The media filters are invalid.', 'vaultweave' ) );
		}
		$mime   = $selection['mime'];
		$filter = $selection['status'];
		$page   = $selection['page'];
		$owner  = $selection['owner'];

		$args = array(
			'post_type'      => 'attachment',
			'post_status'    => 'inherit',
			'posts_per_page' => 10,
			'paged'          => $page,
			'orderby'        => 'ID',
			'order'          => 'DESC',
			'post_mime_type' => $mime,
		);
		if ( $owner ) {
			$args['author'] = $owner;
		}
		if ( 'all' !== $filter ) {
			$state   = VWV_Admission::vwv_read();
			$entries = is_wp_error( $state ) ? null : ( $state['protection']['entries'] ?? array() );
			if ( ! is_array( $entries ) || count( $entries ) > 512 ) {
				return new WP_Error( 'vwv_sources_media_filter', __( 'Saved media protection filters are unavailable.', 'vaultweave' ) );
			}
			$protected = array();
			foreach ( $entries as $entry ) {
				if ( ! is_array( $entry ) || ! is_int( $entry['attachment'] ?? null ) ) {
					return new WP_Error( 'vwv_sources_media_filter', __( 'Saved media protection filters need recovery.', 'vaultweave' ) );
				}
				if ( $entry['attachment'] > 0 ) {
					$status = VWV_Protection::vwv_status( 'media', get_current_user_id(), $entry['attachment'] );
					foreach ( $status['receipts'] ?? array() as $receipt ) {
						if ( 'protected' === ( $receipt['status'] ?? null ) && ( $receipt['members'] ?? 0 ) > 0 && $receipt['members'] === $receipt['mapped'] ) {
							$protected[] = $entry['attachment'];
						}
					}
				}
			}
			$args[ 'protected' === $filter ? 'post__in' : 'post__not_in' ] = $protected ? array_values( array_unique( $protected ) ) : ( 'protected' === $filter ? array( 0 ) : array() );
		}
		return new WP_Query( $args );
	}

	/**
	 * Lists native attachments with real owner, MIME and saved protection filters.
	 *
	 * Receipt filters describe native saved progress; they do not certify HTTP
	 * delivery. Protection and delivery still perform their own current checks.
	 *
	 * @since 1.0.0
	 * @param array  $hidden Current approved media selector.
	 * @param string $instance Unique labels.
	 * @return string
	 */
	private static function vwv_media_list( array $hidden, $instance ) {
		if ( 'media' !== ( $hidden['root'] ?? null ) ) {
			return '';
		}
		$mime   = self::vwv_query( 'vwv_source_mime' );
		$filter = self::vwv_query( 'vwv_source_status' );
		$filter = '' === $filter ? 'all' : $filter;
		$page   = min( 10000, max( 1, absint( self::vwv_query( 'vwv_source_page' ) ) ) );
		$owner  = absint( self::vwv_query( 'vwv_source_owner' ) );
		$query  = self::vwv_media_query(
			array(
				'mime'   => $mime,
				'status' => $filter,
				'page'   => $page,
				'owner'  => $owner,
			)
		);
		if ( is_wp_error( $query ) ) {
			return '<p>' . esc_html( $query->get_error_message() ) . '</p>';
		}
		$html = '<form method="get" action="' . esc_url( admin_url( 'admin.php' ) ) . '"><input type="hidden" name="page" value="vwv-files"><input type="hidden" name="vwv_source_view" value="media"><label for="' . esc_attr( $instance . '-mime' ) . '">' . esc_html__( 'Media type', 'vaultweave' ) . '</label><select name="vwv_source_mime" id="' . esc_attr( $instance . '-mime' ) . '">';
		foreach ( array(
			''                => __( 'All types', 'vaultweave' ),
			'image'           => __( 'Images', 'vaultweave' ),
			'application/pdf' => __( 'PDF', 'vaultweave' ),
			'text/plain'      => __( 'Text', 'vaultweave' ),
		) as $value => $label ) {
			$html .= '<option value="' . esc_attr( $value ) . '"' . selected( $mime, $value, false ) . '>' . esc_html( $label ) . '</option>';
		}
		$html .= '</select><label for="' . esc_attr( $instance . '-owner' ) . '">' . esc_html__( 'Uploader ID (0 for all)', 'vaultweave' ) . '</label><input type="text" name="vwv_source_owner" id="' . esc_attr( $instance . '-owner' ) . '" value="' . esc_attr( (string) $owner ) . '" maxlength="10"><label for="' . esc_attr( $instance . '-status' ) . '">' . esc_html__( 'Saved protection progress', 'vaultweave' ) . '</label><select name="vwv_source_status" id="' . esc_attr( $instance . '-status' ) . '">';
		foreach ( array(
			'all'         => __( 'All progress', 'vaultweave' ),
			'protected'   => __( 'Protected receipt', 'vaultweave' ),
			'unprotected' => __( 'No complete protected receipt', 'vaultweave' ),
		) as $value => $label ) {
			$html .= '<option value="' . esc_attr( $value ) . '"' . selected( $filter, $value, false ) . '>' . esc_html( $label ) . '</option>';
		}
		$html .= '</select><button type="submit">' . esc_html__( 'Filter media', 'vaultweave' ) . '</button></form>';
		$rows  = '<table><thead><tr><th>' . esc_html__( 'Select', 'vaultweave' ) . '</th><th>' . esc_html__( 'Attachment ID', 'vaultweave' ) . '</th><th>' . esc_html__( 'Title', 'vaultweave' ) . '</th><th>' . esc_html__( 'Uploader', 'vaultweave' ) . '</th></tr></thead><tbody>';
		foreach ( $query->posts as $post ) {
			$checkbox = $instance . '-select-' . $post->ID;
			$rows    .= '<tr><td><input type="checkbox" id="' . esc_attr( $checkbox ) . '" name="vwv_ids[]" value="' . esc_attr( (string) $post->ID ) . '"><label class="screen-reader-text" for="' . esc_attr( $checkbox ) . '">' . esc_html(
				sprintf(
					/* translators: %d: native attachment ID. */
					__( 'Select attachment %d', 'vaultweave' ),
					$post->ID
				)
			) . '</label></td><td>' . esc_html( (string) $post->ID ) . '</td><td>' . esc_html( $post->post_title ) . '</td><td>' . esc_html( (string) $post->post_author ) . '</td></tr>';
		}
		$rows .= '</tbody></table>';
		if ( $query->posts ) {
			$fields = '<label for="' . esc_attr( $instance . '-bulk-action' ) . '">' . esc_html__( 'Bulk action', 'vaultweave' ) . '</label><select name="vwv_media_action" id="' . esc_attr( $instance . '-bulk-action' ) . '" required><option value="">' . esc_html__( 'Choose an action', 'vaultweave' ) . '</option><option value="protect_media">' . esc_html__( 'Protect', 'vaultweave' ) . '</option><option value="unprotect_media">' . esc_html__( 'Unprotect', 'vaultweave' ) . '</option></select><p>' . esc_html__( 'Choose up to 10 attachments on this page.', 'vaultweave' ) . '</p>' . $rows;
			$html  .= self::vwv_form(
				'media_bulk',
				$hidden + array(
					'media_mime'   => $mime,
					'media_status' => $filter,
					'media_page'   => $page,
					'media_owner'  => $owner,
				),
				$fields,
				__( 'Apply to selected media', 'vaultweave' )
			);
		} else {
			$html .= $rows . '<p>' . esc_html__( 'No attachments match these filters.', 'vaultweave' ) . '</p>';
		}
		foreach ( array(
			-1 => __( 'Previous media page', 'vaultweave' ),
			1  => __( 'Next media page', 'vaultweave' ),
		) as $offset => $label ) {
			if ( $page + $offset > 0 && $page + $offset <= $query->max_num_pages ) {
				$html .= '<a href="' . esc_url(
					add_query_arg(
						array(
							'page'              => 'vwv-files',
							'vwv_source_view'   => 'media',
							'vwv_source_mime'   => $mime,
							'vwv_source_owner'  => $owner,
							'vwv_source_status' => $filter,
							'vwv_source_page'   => $page + $offset,
						),
						admin_url( 'admin.php' )
					)
				) . '">' . esc_html( $label ) . '</a> ';
			}
		}
		return $html;
	}

	/**
	 * Renders actual retained native batch progress and exact recovery identity.
	 *
	 * @since 1.0.0
	 * @param string $selector Approved root selector.
	 * @param array  $hidden Current root revision.
	 * @return string
	 */
	private static function vwv_progress_html( $selector, array $hidden ) {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return '<p>' . esc_html__( 'Current source progress is unavailable.', 'vaultweave' ) . '</p>';
		}
		$html    = '<h3>' . esc_html__( 'Import progress', 'vaultweave' ) . '</h3>';
		$batches = $state['imports']['batches'] ?? array();
		if ( ! is_array( $batches ) || is_wp_error( VWV_Imports::vwv_capacity( $state ) ) ) {
			return $html . '<p>' . esc_html__( 'Import receipts require recovery.', 'vaultweave' ) . '</p>';
		}
		$found = false;
		foreach ( $batches as $batch => $receipt ) {
			if ( ! is_array( $receipt ) || ( $receipt['root'] ?? null ) !== $selector || ( $receipt['actor'] ?? null ) !== get_current_user_id() || ! self::vwv_hex( $batch ) ) {
				continue;
			}
			$status = VWV_Imports::vwv_status( $batch, get_current_user_id() );
			if ( is_wp_error( $status ) ) {
				$html .= '<p>' . esc_html__( 'A retained batch is unavailable under current access.', 'vaultweave' ) . '</p>';
				continue;
			}
			$found = true;
			if ( ! empty( $status['compacted'] ) ) {
				$html .= '<p>' . esc_html__( 'Verified completion receipt; source instructions have been retired.', 'vaultweave' ) . '</p>'; }
			$html .= '<div class="vwv-source-receipt"><p><strong>' . esc_html__( 'Batch', 'vaultweave' ) . '</strong> <code>' . esc_html( $batch ) . '</code></p><p>' . esc_html(
				sprintf(
				/* translators: 1: completed, 2: review, 3: errors, 4: pending, 5: uncertain, 6: processing. */
					__( 'Complete: %1$d; review: %2$d; errors: %3$d; pending: %4$d; uncertain: %5$d; processing: %6$d.', 'vaultweave' ),
					$status['complete'],
					$status['review'],
					$status['error'],
					$status['pending'],
					$status['uncertain'],
					$status['processing']
				)
			) . '</p><ul>';
			$reviewable = 0;
			foreach ( $state['protection']['entries'] ?? array() as $entry ) {
				if ( is_array( $entry ) && is_array( $entry['batches'] ?? null ) && in_array( $batch, $entry['batches'], true ) && ( $entry['selector'] ?? null ) === $selector && 'unprotected' !== ( $entry['status'] ?? null ) ) {
					++$reviewable;
				}
			}
			foreach ( $status['rows'] as $index => $row ) {
				$review_controls = '';
				$original        = $receipt['rows'][ $index ] ?? null;
				$mapping         = is_array( $original ) ? ( $state['imports']['mappings'][ $original['mapping'] ?? '' ] ?? null ) : null;
				$configuration   = $state['sources']['revision'] ?? null;
				if ( 1 === $reviewable && current_user_can( 'manage_vwv' ) && ! isset( $receipt['storage'] ) && in_array( $row['status'], array( 'processing', 'uncertain' ), true ) && is_array( $original ) && is_array( $mapping ) && is_int( $configuration ) && self::vwv_hex( $original['claim'] ?? null ) ) {
					$fingerprint     = VWV_Source_Runtime::vwv_digest( array( $batch, $index, $receipt['root'], $receipt['revision'], $receipt['root_fingerprint'], $original, $mapping, $configuration ) );
					$review_controls = self::vwv_form(
						'review_import',
						$hidden + array(
							'batch'         => $batch,
							'row_index'     => $index,
							'operation_id'  => $original['operation'],
							'claim'         => $original['claim'],
							'mapping'       => $original['mapping'],
							'configuration' => $configuration,
							'review_digest' => $fingerprint,
						),
						'<p>' . esc_html__( 'Review this row and its diagnostic above before continuing. The server must prove the previous writer stopped and no publication exists. Incomplete evidence keeps the row uncertain; ordinary Resume does not authorize another publication.', 'vaultweave' ) . '</p>',
						__( 'Review and recover interrupted import', 'vaultweave' )
					);
				}
				$html .= '<li>' . esc_html(
					sprintf(
					/* translators: 1: source row, 2: native status, 3: native error code. */
						__( 'Row %1$d: %2$s %3$s', 'vaultweave' ),
						$row['number'],
						$row['status'],
						$row['error']
					)
				) . $review_controls . '</li>';
			}
			$html   .= '</ul>';
			$mapping = false;
			foreach ( $state['protection']['entries'] ?? array() as $entry ) {
				if ( is_array( $entry ) && is_array( $entry['batches'] ?? null ) && in_array( $batch, $entry['batches'], true ) && 'protected' !== ( $entry['status'] ?? null ) ) {
					$mapping = true;
				}
			}
			if ( $mapping ) {
				$html .= self::vwv_form( 'protect_step', $hidden + array( 'batch' => $batch ), '', __( 'Resume protected-source mapping', 'vaultweave' ) );
			}
			if ( ! $status['terminal'] ) {
				$html .= self::vwv_form( 'step', $hidden + array( 'batch' => $batch ), '', __( 'Resume up to 10 import rows', 'vaultweave' ) );
				$html .= self::vwv_form( 'queue', $hidden + array( 'batch' => $batch ), '', __( 'Queue current batch', 'vaultweave' ) );
			}
			$html .= '</div>';
		}
		if ( ! $found ) {
			$html .= '<p>' . esc_html__( 'No import batches are currently retained for this source and account.', 'vaultweave' ) . '</p>';
		}
		$lease = $state['protection']['lease'] ?? array();
		if ( is_array( $lease ) && ( $lease['selector'] ?? null ) === $selector && self::vwv_hex( $lease['claim'] ?? null ) && is_int( $state['protection']['revision'] ?? null ) ) {
			$html .= self::vwv_form(
				'recover',
				array(
					'claim'    => $lease['claim'],
					'revision' => $state['protection']['revision'],
				),
				'<p>' . esc_html__( 'An unfinished source effect remains reserved. Recovery requires the server to prove this exact worker has stopped; elapsed time is insufficient.', 'vaultweave' ) . '</p>',
				__( 'Reconcile retained protection claim', 'vaultweave' )
			);
		}
		return $html;
	}

	/**
	 * Renders fixed-schema import controls for one configured source.
	 *
	 * @since 1.0.0
	 * @param array  $hidden Trusted root selection.
	 * @param string $instance Unique label prefix.
	 * @return string
	 */
	private static function vwv_transfer_html( array $hidden, $instance ) {
		$fields = self::vwv_formats( $instance . '-format' ) . '<label for="' . esc_attr( $instance . '-file' ) . '">' . esc_html__( 'File metadata document', 'vaultweave' ) . '</label><input type="file" name="vwv_document" id="' . esc_attr( $instance . '-file' ) . '" accept=".json,.xml,.csv" required><p>' . esc_html__( 'Maximum 4 MiB. Use the sample schema. Source bytes must already exist inside the selected approved root, or belong to the specified native attachment. Imported password requirements remain locked until reconfigured.', 'vaultweave' ) . '</p>';
		return self::vwv_form( 'import', $hidden, $fields, __( 'Validate and prepare import', 'vaultweave' ) );
	}

	/**
	 * Parses a bounded browser numeric list without accepting paths or authority.
	 *
	 * @since 1.0.0
	 * @param string $value Native unslashed field.
	 * @return array|WP_Error
	 */
	private static function vwv_browser_ids( $value ) {
		if ( strlen( $value ) > 1200 || ! preg_match( '/^[1-9][0-9]*(?:[ ,]+[1-9][0-9]*)*$/D', trim( $value ) ) ) {
			return self::vwv_error( 'selection' );
		}
		$ids = array();
		foreach ( preg_split( '/[ ,]+/', trim( $value ) ) as $part ) {
			if ( strlen( $part ) > 10 || (int) $part < 1 ) {
				return self::vwv_error( 'selection' );
			}
			$ids[] = (int) $part;
		}
		return self::vwv_ids( $ids, 100 ) ? $ids : self::vwv_error( 'selection' );
	}

	/**
	 * Handles the exact native POST form, with no arbitrary return URL.
	 *
	 * Uploaded native tmp_name is never unslashed: it is an operating-system path.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_handle() {
		$operation = isset( $_POST['vwv_operation'] ) && is_string( $_POST['vwv_operation'] ) ? sanitize_key( wp_unslash( $_POST['vwv_operation'] ) ) : '';
		$nonce     = isset( $_POST['_vwv_nonce'] ) && is_string( $_POST['_vwv_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_vwv_nonce'] ) ) : '';
		if ( is_wp_error( self::vwv_actor() ) || ! wp_verify_nonce( $nonce, 'vwv_sources_' . $operation ) || 'post' !== ( isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '' ) ) {
			wp_die( esc_html__( 'This source request is unauthorized or expired.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$input = array( 'nonce' => $nonce );
		foreach ( array( 'root', 'config', 'batch', 'claim', 'format', 'label', 'anchor', 'relative', 'operation_id', 'mapping', 'review_digest' ) as $key ) {
			$name = 'vwv_' . $key;
			if ( isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) ) {
				$input[ $key ] = sanitize_text_field( wp_unslash( $_POST[ $name ] ) );
			}
		}
		foreach ( array( 'revision', 'interval', 'row_index', 'configuration' ) as $key ) {
			$name = 'vwv_' . $key;
			if ( isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) && preg_match( '/^[0-9]{1,10}$/D', sanitize_text_field( wp_unslash( $_POST[ $name ] ) ) ) ) {
				$input[ $key ] = (int) sanitize_text_field( wp_unslash( $_POST[ $name ] ) );
			}
		}
		if ( 'configure' === $operation ) {
			foreach ( array( 'enabled', 'pull_enabled', 'url_replacement' ) as $key ) {
				$input[ $key ] = isset( $_POST[ 'vwv_' . $key ] ) && '1' === $_POST[ 'vwv_' . $key ];
			}
		}
		if ( 'automatic' === $operation ) {
			$input['auto_protect'] = isset( $_POST['vwv_auto_protect'] ) && '1' === $_POST['vwv_auto_protect'];
			foreach ( array( 'auto_types', 'auto_roles' ) as $key ) {
				$name          = 'vwv_' . $key;
				$value         = isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) ? sanitize_text_field( wp_unslash( $_POST[ $name ] ) ) : '';
				$input[ $key ] = '' === trim( $value ) ? array() : array_map( 'trim', explode( ',', $value ) );
			}
		}
		$result = null;
		if ( 'media_bulk' === $operation ) {
			$raw = array();
			foreach ( array( 'media_action', 'media_mime', 'media_status', 'media_page', 'media_owner' ) as $key ) {
				$name        = 'vwv_' . $key;
				$raw[ $key ] = isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) ? sanitize_text_field( wp_unslash( $_POST[ $name ] ) ) : null;
			}
			$raw['ids'] = isset( $_POST['vwv_ids'] ) && is_array( $_POST['vwv_ids'] ) && count( $_POST['vwv_ids'] ) <= 10 ? array_map( 'sanitize_text_field', wp_unslash( $_POST['vwv_ids'] ) ) : null;
			$selection  = self::vwv_media_input( $raw );
			if ( is_wp_error( $selection ) ) {
				$result = $selection;
			} else {
				$input += $selection;
			}
		}
		if ( 'media_bulk' !== $operation && isset( $_POST['vwv_ids'] ) && is_string( $_POST['vwv_ids'] ) ) {
			$ids = self::vwv_browser_ids( sanitize_text_field( wp_unslash( $_POST['vwv_ids'] ) ) );
			if ( is_wp_error( $ids ) ) {
				$result = $ids;
			} else {
				$input['ids'] = $ids;
			}
		}
		if ( 'import' === $operation ) {
			$upload = array();
			if ( isset( $_FILES['vwv_document']['tmp_name'], $_FILES['vwv_document']['error'], $_FILES['vwv_document']['size'] ) && is_string( $_FILES['vwv_document']['tmp_name'] ) ) {
				$upload = array(
					'tmp_name' => sanitize_text_field( $_FILES['vwv_document']['tmp_name'] ),
					'error'    => absint( $_FILES['vwv_document']['error'] ),
					'size'     => absint( $_FILES['vwv_document']['size'] ),
				);
			}
			$path = $upload['tmp_name'] ?? null;
			if ( UPLOAD_ERR_OK !== ( $upload['error'] ?? null ) || ! is_string( $path ) || ! is_uploaded_file( $path ) || ! is_int( $upload['size'] ?? null ) || $upload['size'] < 1 || $upload['size'] > 4194304 || filesize( $path ) !== $upload['size'] ) {
				$result = self::vwv_error( 'upload' );
			} else {
				try {
					$stream         = new SplFileObject( $path, 'rb' );
					$input['bytes'] = $stream->fread( $upload['size'] );
				} catch ( RuntimeException $exception ) {
					$input['bytes'] = null;
				}
				if ( ! is_string( $input['bytes'] ) || strlen( $input['bytes'] ) !== $upload['size'] ) {
					$result = self::vwv_error( 'upload_read' );
				}
			}
		}
		$result = null === $result ? self::vwv_submit( $operation, $input ) : $result;
		nocache_headers();
		if ( ! is_wp_error( $result ) && in_array( $operation, array( 'sample', 'export' ), true ) ) {
			self::vwv_download( $result, $input['format'] ?? 'json' );
		}
		if ( isset( $_POST['vwv_async'] ) && '1' === $_POST['vwv_async'] ) {
			if ( is_wp_error( $result ) ) {
				wp_send_json_error(
					array(
						'message' => $result->get_error_message(),
						'code'    => $result->get_error_code(),
					),
					400
				);
			}
			$view = isset( $_POST['vwv_view'] ) && is_string( $_POST['vwv_view'] ) ? sanitize_key( wp_unslash( $_POST['vwv_view'] ) ) : 'sources';
			$view = in_array( $view, array( 'sources', 'media', 'transfer' ), true ) ? $view : 'sources';
			wp_send_json_success(
				array(
					'message' => $result['message'] ?? __( 'The source action returned current native progress.', 'vaultweave' ),
					'result'  => $result,
					'html'    => self::vwv_render( $view ),
				)
			);
		}
		status_header( is_wp_error( $result ) ? 400 : 200 );
		echo '<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow"><title>' . esc_html__( 'Source result', 'vaultweave' ) . '</title></head><body><main><h1>' . esc_html__( 'Source result', 'vaultweave' ) . '</h1><p role="status">' . esc_html( is_wp_error( $result ) ? $result->get_error_message() : ( $result['message'] ?? __( 'Current native progress is shown below.', 'vaultweave' ) ) ) . '</p>';
		if ( ! is_wp_error( $result ) ) {
			echo '<pre>' . esc_html( wp_json_encode( $result, JSON_PRETTY_PRINT ) ) . '</pre>';
		}
		echo '<p><a href="' . esc_url( admin_url( 'admin.php?page=vwv-files' ) ) . '">' . esc_html__( 'Return to Files', 'vaultweave' ) . '</a></p></main></body></html>';
		exit;
	}

	/**
	 * Delivers only actual native metadata export bytes.
	 *
	 * @since 1.0.0
	 * @param array  $result Native export result.
	 * @param string $format Validated fixed format.
	 * @return void
	 */
	private static function vwv_download( array $result, $format ) {
		if ( ! is_string( $result['bytes'] ?? null ) || strlen( $result['bytes'] ) > 4194304 || ! is_string( $result['mime'] ?? null ) ) {
			wp_die( esc_html__( 'The metadata export could not be verified.', 'vaultweave' ), '', array( 'response' => 400 ) );
		}
		header( 'Content-Type: ' . $result['mime'] );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Content-Disposition: attachment; filename="vaultweave-files.' . $format . '"' );
		header( 'Content-Length: ' . strlen( $result['bytes'] ) );
		$output = new SplFileObject( 'php://output', 'wb' );
		$output->fwrite( $result['bytes'] );
		exit;
	}

	/**
	 * Validates immutable directory data without filesystem or account effects.
	 *
	 * @since 1.0.0
	 * @param mixed $definition Proposed stored definition.
	 * @return bool
	 */
	public static function vwv_definition_valid( $definition ) {
		if ( ! is_array( $definition ) || array_diff( array_keys( $definition ), array( 'kind', 'anchor', 'relative', 'label', 'owner' ) ) || 5 !== count( $definition ) || 'directory' !== ( $definition['kind'] ?? null ) || ! in_array( $definition['anchor'] ?? null, array( 'site', 'content' ), true ) || ! is_int( $definition['owner'] ?? null ) || $definition['owner'] < 1 || ! is_string( $definition['label'] ?? null ) || '' === trim( $definition['label'] ) || strlen( $definition['label'] ) > 160 || sanitize_text_field( $definition['label'] ) !== $definition['label'] || wp_check_invalid_utf8( $definition['label'] ) !== $definition['label'] || ! is_string( $definition['relative'] ?? null ) || '' === $definition['relative'] || strlen( $definition['relative'] ) > 1024 || wp_check_invalid_utf8( $definition['relative'] ) !== $definition['relative'] || preg_match( '/[\x00-\x20\x7f%:#?\\\\]/', $definition['relative'] ) ) {
			return false;
		}
		return ! array_intersect( explode( '/', $definition['relative'] ), array( '', '.', '..' ) );
	}

	/**
	 * Enrolls one disabled immutable directory using existing source state.
	 *
	 * Native path inspection and randomness occur before the pure candidate.
	 * Stored definitions never become a browser-selected root authorization.
	 *
	 * @since 1.0.0
	 * @param int   $actor Actual authenticated manager.
	 * @param array $input Typed enrollment fields and displayed revision.
	 * @return array|WP_Error
	 */
	private static function vwv_enroll( $actor, array $input ) {
		if ( ! class_exists( 'VWV_Source_Native' ) || ! is_int( $input['revision'] ?? null ) || array_diff( array_keys( $input ), array( 'nonce', 'revision', 'label', 'anchor', 'relative' ) ) ) {
			return self::vwv_error( 'enrollment' );
		}
		$prepared = VWV_Source_Native::vwv_prepare_root( $actor, array_intersect_key( $input, array_flip( array( 'label', 'anchor', 'relative' ) ) ) );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		$session    = wp_get_session_token();
		$definition = $prepared['definition'];
		$id         = 'source_' . bin2hex( random_bytes( 16 ) );
		$result     = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $actor, $session, $definition, $id, $input ) {
				if ( get_current_user_id() !== $actor || ! current_user_can( 'manage_vwv' ) || '' === $session || wp_get_session_token() !== $session ) {
					return self::vwv_error( 'permission' );
				}
				$value = self::vwv_state( $candidate );
				if ( is_wp_error( $value ) || $value['revision'] !== $input['revision'] || ! self::vwv_quiet( $candidate ) || isset( $value['roots'][ $id ] ) || count( $value['roots'] ) >= 20 + ( isset( $value['roots']['media'] ) ? 1 : 0 ) ) {
					return self::vwv_error( 'outstanding_or_changed' );
				}
				foreach ( $value['roots'] as $choice ) {
					$existing = $choice['definition'] ?? null;
					if ( is_array( $existing ) && $existing['anchor'] === $definition['anchor'] && ( $existing['relative'] === $definition['relative'] || str_starts_with( strtolower( $existing['relative'] ), strtolower( $definition['relative'] ) . '/' ) || str_starts_with( strtolower( $definition['relative'] ), strtolower( $existing['relative'] ) . '/' ) ) ) {
						return self::vwv_error( 'overlap' );
					}
				}
				$value['roots'][ $id ] = array(
					'enabled'      => false,
					'pull_enabled' => false,
					'interval'     => 86400,
					'revision'     => str_repeat( '0', 32 ),
					'definition'   => $definition,
				);
				++$value['revision'];
				$candidate['sources'] = $value;
				return is_wp_error( self::vwv_state( $candidate ) ) ? self::vwv_error( 'capacity' ) : $candidate;
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return array(
			'state'   => 'enrolled',
			'root'    => $id,
			'label'   => $definition['label'],
			'message' => __( 'Directory added and disabled. Review its current source choices before enabling protection or imports. Enrollment does not verify server denial or schedule a pull.', 'vaultweave' ),
		);
	}

	/**
	 * Renders the existing native form pattern for directory enrollment.
	 *
	 * @since 1.0.0
	 * @param int    $revision Displayed source revision.
	 * @param string $instance Unique component prefix.
	 * @return string
	 */
	private static function vwv_enrollment_html( $revision, $instance ) {
		$fields = '<label for="' . esc_attr( $instance . '-label' ) . '">' . esc_html__( 'Directory label', 'vaultweave' ) . '</label><input type="text" id="' . esc_attr( $instance . '-label' ) . '" name="vwv_label" maxlength="160" required><label for="' . esc_attr( $instance . '-anchor' ) . '">' . esc_html__( 'Native location', 'vaultweave' ) . '</label><select id="' . esc_attr( $instance . '-anchor' ) . '" name="vwv_anchor"><option value="content">' . esc_html__( 'WordPress content', 'vaultweave' ) . '</option><option value="site">' . esc_html__( 'WordPress installation', 'vaultweave' ) . '</option></select><label for="' . esc_attr( $instance . '-relative' ) . '">' . esc_html__( 'Existing relative directory', 'vaultweave' ) . '</label><input type="text" id="' . esc_attr( $instance . '-relative' ) . '" name="vwv_relative" maxlength="1024" required><p>' . esc_html__( 'Enter an existing directory below the selected location, such as private-downloads. Do not enter an absolute path or URL. Code directories, linked paths and overlapping sources cannot be enrolled. Its location is fixed after enrollment.', 'vaultweave' ) . '</p>';
		return '<section class="vwv-source-panel"><h3>' . esc_html__( 'Add directory', 'vaultweave' ) . '</h3>' . self::vwv_form( 'enroll', array( 'revision' => $revision ), $fields, __( 'Add disabled directory', 'vaultweave' ) ) . '</section>';
	}
}
