<?php
/**
 * Explicit private examples using the existing protected-file engines.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Owns four fixed example receipts, never a general importer or job queue.
 *
 * @since 1.0.0
 */
final class VWV_Demos {

	/**
	 * Request-local creation handles; never browser credentials.
	 *
	 * @var array
	 */
	private static $vwv_proofs = array();

	/**
	 * Request-local exact retirement candidates.
	 *
	 * @var array
	 */
	private static $vwv_trash = array();

	/**
	 * Request-local exact restoration claims, never native generic restore authority.
	 *
	 * @var array
	 */
	private static $vwv_restore = array();

	/**
	 * Whether structural hooks were installed.
	 *
	 * @var bool
	 */
	private static $vwv_registered = false;

	/**
	 * Registers controls only, without creating examples or persistent state.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		if ( self::$vwv_registered ) {
			return;
		}
		self::$vwv_registered = true;
		add_action( 'vwv_admin_demos', array( __CLASS__, 'vwv_render' ) );
		add_action( 'admin_post_vwv_demos', array( __CLASS__, 'vwv_handle' ) );
		add_filter( 'pre_trash_post', array( __CLASS__, 'vwv_trash_guard' ), 10, 3 );
		add_filter( 'pre_untrash_post', array( __CLASS__, 'vwv_restore_guard' ), 10, 3 );
		add_filter( 'wp_untrash_post_status', array( __CLASS__, 'vwv_restore_status' ), 10, 3 );
		add_filter( 'pre_delete_post', array( __CLASS__, 'vwv_delete_guard' ), 10, 2 );
	}

	/**
	 * Returns the four fixed examples and original, nonpersonal source bytes.
	 *
	 * @since 1.0.0
	 * @return array Fixed catalog, not customer configuration.
	 */
	public static function vwv_catalog() {
		return array(
			'welcome_document'   => array(
				'kind'        => 'document',
				'title'       => __( 'Demo – Welcome guide', 'vaultweave' ),
				'description' => __( 'A small protected guide for exploring your private library.', 'vaultweave' ),
				'name'        => 'welcome-guide.txt',
				'bytes'       => "VaultWeave private library example\n\nFind this guide in Files. New examples belong to the importing account and require sign-in.\nUse the protected download to read the original bytes. Existing access rules still apply.\nReplace a file only deliberately; previous versions remain recoverable.\nThis fictional example contains no personal or confidential information.\n",
			),
			'review_document'    => array(
				'kind'        => 'document',
				'title'       => __( 'Demo – Review checklist', 'vaultweave' ),
				'description' => __( 'An original fictional checklist for a protected document review.', 'vaultweave' ),
				'name'        => 'review-checklist.csv',
				'bytes'       => "task,status\nCheck document title,To review\nRead the protected guide,To review\nConfirm the current version,To review\n",
			),
			'onboarding_package' => array(
				'kind'        => 'package',
				'title'       => __( 'Demo – Onboarding package', 'vaultweave' ),
				'description' => __( 'Download the guide and checklist together. Each file keeps its own access rules.', 'vaultweave' ),
				'children'    => array(
					'welcome_document' => 'welcome-guide.txt',
					'review_document'  => 'review-checklist.csv',
				),
			),
			'review_package'     => array(
				'kind'        => 'package',
				'title'       => __( 'Demo – Review package', 'vaultweave' ),
				'description' => __( 'Select the checklist, the guide or both using the existing package download controls.', 'vaultweave' ),
				'children'    => array(
					'review_document'  => 'checklist.csv',
					'welcome_document' => 'read-first.txt',
				),
			),
		);
	}

	/**
	 * Returns a safe failure without private sources or state.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable error category.
	 * @return WP_Error Explicit failure.
	 */
	private static function vwv_error( $reason ) {
		return new WP_Error( 'vwv_demo_' . $reason, __( 'The examples could not be changed safely. Refresh Tools. Changed files and uncertain operations are preserved for review.', 'vaultweave' ) );
	}

	/**
	 * Reads the real current manager and native cookie session.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Actor and session binding.
	 */
	private static function vwv_actor() {
		$actor   = get_current_user_id();
		$session = wp_get_session_token();
		return $actor > 0 && current_user_can( 'manage_vwv' ) && get_userdata( $actor ) && is_string( $session ) && '' !== $session ? array( $actor, hash_hmac( 'sha256', $session, wp_salt( 'nonce' ) ) ) : self::vwv_error( 'authority' );
	}

	/**
	 * Digests exact typed internal values.
	 *
	 * @since 1.0.0
	 * @param mixed $value Internal value.
	 * @return string SHA-256 digest.
	 */
	private static function vwv_hash( $value ) {
		return hash( 'sha256', maybe_serialize( $value ) );
	}

	/**
	 * Validates the existing bounded receipt namespace without initialization.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission candidate.
	 * @return array|WP_Error Existing namespace or canonical absent default.
	 */
	private static function vwv_namespace( array $state ) {
		$namespace = array_key_exists( 'demos', $state ) ? $state['demos'] : array(
			'schema' => 1,
			'rows'   => array(),
		);
		if ( ! is_array( $namespace ) || array_keys( $namespace ) !== array( 'schema', 'rows' ) || 1 !== $namespace['schema'] || ! is_array( $namespace['rows'] ) || array_diff( array_keys( $namespace['rows'] ), array_keys( self::vwv_catalog() ) ) || strlen( maybe_serialize( $namespace ) ) > 32768 ) {
			return self::vwv_error( 'state' );
		}
		foreach ( $namespace['rows'] as $key => $row ) {
			if ( ! is_array( $row ) || array_keys( $row ) !== array( 'operation', 'owner', 'session', 'status', 'source', 'definition', 'file', 'initial' ) || ! is_string( $row['operation'] ) || ! preg_match( '/^[a-f0-9]{32}$/D', $row['operation'] ) || ! is_int( $row['owner'] ) || $row['owner'] < 1 || ! is_string( $row['session'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $row['session'] ) || ! in_array( $row['status'], array( 'creating', 'available', 'uncertain', 'removing', 'removed', 'restoring' ), true ) || ! is_string( $row['source'] ) || strlen( $row['source'] ) > 2048 || ! is_array( $row['definition'] ) || ! is_int( $row['file'] ) || $row['file'] < 0 || ! is_string( $row['initial'] ) || ( '' !== $row['initial'] && ! preg_match( '/^[a-f0-9]{64}$/D', $row['initial'] ) ) ) {
				return self::vwv_error( 'state' );
			}
			$kind = self::vwv_catalog()[ $key ]['kind'];
			if ( ( 'document' === $kind && ( ! $row['source'] || $row['definition'] ) ) || ( 'package' === $kind && ( '' !== $row['source'] || count( $row['definition'] ) !== 2 ) ) || ( in_array( $row['status'], array( 'available', 'removing', 'removed', 'restoring' ), true ) && ( $row['file'] < 1 || '' === $row['initial'] ) ) ) {
				return self::vwv_error( 'state' );
			}
		}
		return $namespace;
	}

	/**
	 * Projects one Reports subject's receipts without native reads or authority.
	 *
	 * Reports owns the authenticated export or erasure claim. Signed ownership,
	 * source definitions and uncertain operation evidence remain recoverable.
	 *
	 * @since 1.0.0
	 * @param array $state Exact current Admission candidate.
	 * @param int   $subject Actual Reports account subject.
	 * @return array|WP_Error Exact owned rows or invalid namespace.
	 */
	public static function vwv_privacy_inventory( array $state, int $subject ) {
		$space = self::vwv_namespace( $state );
		if ( $subject < 0 || is_wp_error( $space ) ) {
			return self::vwv_error( 'state' );
		}
		$rows = array();
		foreach ( $space['rows'] as $key => $row ) {
			if ( $row['owner'] === $subject ) {
				$rows[ $key ] = $row;
			}
		}
		return $rows;
	}

	/**
	 * Derives a site-bound signed native marker from an actual reserved row.
	 *
	 * @since 1.0.0
	 * @param string $key Fixed example key.
	 * @param array  $row Actual reserved receipt.
	 * @return array Immutable native binding.
	 */
	private static function vwv_marker( $key, array $row ) {
		$marker              = array(
			'schema'      => 1,
			'key'         => $key,
			'operation'   => $row['operation'],
			'owner'       => $row['owner'],
			'fingerprint' => self::vwv_hash( array( $row['source'], $row['definition'] ) ),
		);
		$marker['signature'] = hash_hmac( 'sha256', maybe_serialize( $marker ), wp_salt( 'auth' ) );
		return $marker;
	}

	/**
	 * Validates a native binding against its actual fixed operation.
	 *
	 * @since 1.0.0
	 * @param array $state Exact current Admission candidate.
	 * @param array $record Current native internal record.
	 * @return array|WP_Error Catalog key and durable row.
	 */
	private static function vwv_bound( array $state, array $record ) {
		$namespace = self::vwv_namespace( $state );
		$marker    = $record['integration']['demo'] ?? null;
		$key       = is_array( $marker ) ? ( $marker['key'] ?? '' ) : '';
		if ( ! is_string( $key ) || ! isset( self::vwv_catalog()[ $key ] ) ) {
			return self::vwv_error( 'binding' );
		}
		$row = is_wp_error( $namespace ) ? null : ( $namespace['rows'][ $key ] ?? null );
		if ( ! is_array( $row ) || self::vwv_marker( $key, $row ) !== $marker || $record['owner'] !== $row['owner'] || ( $row['file'] && $row['file'] !== $record['id'] ) ) {
			return self::vwv_error( 'binding' );
		}
		return array( $key, $row );
	}

	/**
	 * Validates an actual request-local creation handle without filesystem work.
	 *
	 * @since 1.0.0
	 * @param string $handle Opaque server-only handle.
	 * @param string $kind Document or package creation.
	 * @return array|WP_Error Bound marker, locator and expected source definition.
	 */
	public static function vwv_operation_current( $handle, $kind ) {
		$proof = is_string( $handle ) ? ( self::$vwv_proofs[ $handle ] ?? null ) : null;
		$actor = self::vwv_actor();
		$state = VWV_Admission::vwv_read();
		$rows  = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( ! is_array( $proof ) || $proof['kind'] !== $kind || $proof['expires'] < microtime( true ) || is_wp_error( $actor ) || $proof['actor'] !== $actor || is_wp_error( $rows ) || ( $rows['rows'][ $proof['key'] ] ?? null ) !== $proof['row'] || 'creating' !== $proof['row']['status'] ) {
			return self::vwv_error( 'operation' );
		}
		return array(
			'marker'      => self::vwv_marker( $proof['key'], $proof['row'] ),
			'locator'     => 'vwv-demo-' . $proof['row']['operation'],
			'source'      => $proof['row']['source'],
			'definition'  => $proof['row']['definition'],
			'owner'       => $proof['row']['owner'],
			'title'       => self::vwv_catalog()[ $proof['key'] ]['title'],
			'description' => self::vwv_catalog()[ $proof['key'] ]['description'],
		);
	}

	/**
	 * Suppresses only a genuinely bound initial upload's recipient expansion.
	 *
	 * This does not alter publication facts, sequence, later events or Policy.
	 *
	 * @since 1.0.0
	 * @param array $state Exact current Admission candidate.
	 * @param array $fact Existing signed-source fact being expanded.
	 * @param int   $file Actual native file.
	 * @return bool|WP_Error True for ordinary eligibility; false for initial demos.
	 */
	public static function vwv_notice_eligible( array $state, array $fact, $file ) {
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $record ) || ! isset( $record['integration']['demo'] ) || 'upload' !== ( $fact['kind'] ?? null ) ) {
			return true;
		}
		$bound = self::vwv_bound( $state, $record );
		$key   = $record['integration']['notices']['first'] ?? null;
		$first = is_string( $key ) ? ( $record['integration']['notices']['operations'][ $key ] ?? null ) : null;
		if ( is_wp_error( $bound ) || ! is_array( $first ) || ! VWV_Store::vwv_notice_receipt( $file, $first ) ) {
			return self::vwv_error( 'notice' );
		}
		return ! ( true === $first['first'] && ( $fact['operation'] ?? null ) === $key && 'file' === ( $fact['scope'] ?? null ) && ( $fact['file'] ?? null ) === $file && ( $fact['target'] ?? null ) === $file && ( $fact['result'] ?? null ) === $first['result'] && ( $fact['time'] ?? null ) === $first['time'] );
	}

	/**
	 * Captures exact native user-editable metadata, with narrow derived exclusions.
	 *
	 * No filesystem or external callback is used, including inside Store CAS.
	 *
	 * @since 1.0.0
	 * @param array $record Current native internal record.
	 * @param array $state Current Admission candidate.
	 * @param bool  $retired Whether the exact own retirement status is normalized.
	 * @return string|WP_Error Exact baseline digest.
	 */
	private static function vwv_snapshot( array $record, array $state, $retired = false ) {
		$post   = get_post( $record['id'] );
		$policy = $state['policies'][ $record['id'] ] ?? null;
		if ( ! $post || 'vwv_file' !== $post->post_type || ! in_array( $post->post_status, $retired ? array( 'private', 'trash' ) : array( 'private' ), true ) || ! is_array( $policy ) ) {
			return self::vwv_error( 'snapshot' );
		}
		$draft = VWV_Policy::vwv_file_draft( $state, $record['id'] );
		if ( is_wp_error( $draft ) || $draft['enabled'] || 0 < $draft['cutoff'] ) {
			return self::vwv_error( 'snapshot' );
		}
		$terms = array();
		foreach ( array( 'category', 'folder', 'tag' ) as $kind ) {
			$ids = wp_get_object_terms( $record['id'], 'vwv_' . $kind, array( 'fields' => 'ids' ) );
			if ( is_wp_error( $ids ) || ! is_array( $ids ) ) {
				return self::vwv_error( 'snapshot' );
			}
			sort( $ids, SORT_NUMERIC );
			$terms[ $kind ] = $ids;
		}
		foreach ( $record['integration']['notices']['operations'] ?? array() as $key => $receipt ) {
			if ( ! is_array( $receipt ) || ! is_bool( $receipt['ack'] ?? null ) || ! VWV_Store::vwv_notice_receipt( $record['id'], $receipt ) ) {
				return self::vwv_error( 'snapshot' );
			}
			unset( $record['integration']['notices']['operations'][ $key ]['ack'] );
		}
		if ( $retired && 'demo_removed' === $record['status'] ) {
			$record['status'] = 'protected';
		}
		if ( array_key_exists( 'package_archives', $record['integration'] ?? array() ) ) {
			$archives   = $record['integration']['package_archives'];
			$definition = $record['integration']['package'] ?? null;
			$keys       = array( 'schema', 'package', 'revision', 'fingerprint', 'actor', 'session', 'selection', 'sources', 'outputs', 'total', 'path', 'size', 'sha256', 'created', 'seal' );
			if ( ! is_array( $definition ) || ! is_array( $archives ) || count( $archives ) > 8 ) {
				return self::vwv_error( 'snapshot' );
			}
			$fingerprint = hash( 'sha256', wp_json_encode( array( $definition, $record['owner'], $record['status'] ) ) );
			foreach ( $archives as $key => $archive ) {
				if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $key ) || ! is_array( $archive ) || count( $archive ) !== count( $keys ) || array_diff( array_keys( $archive ), $keys ) || 1 !== $archive['schema'] || $record['id'] !== $archive['package'] || ( $definition['revision'] ?? null ) !== $archive['revision'] || $fingerprint !== $archive['fingerprint'] || ! is_int( $archive['created'] ) || $archive['created'] < 1 || $archive['created'] > time() || ! is_string( $archive['seal'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $archive['seal'] ) ) {
					return self::vwv_error( 'snapshot' );
				}
				$unsigned = $archive;
				unset( $unsigned['seal'] );
				$json = wp_json_encode( $unsigned );
				if ( ! is_string( $json ) || ! hash_equals( hash_hmac( 'sha256', $json, wp_salt( 'auth' ) ), $archive['seal'] ) ) {
					return self::vwv_error( 'snapshot' );
				}
			}
			unset( $record['integration']['package_archives'] );
		}
		$post_name = $post->post_name;
		if ( $retired && 'trash' === $post->post_status && str_ends_with( $post_name, '__trashed' ) ) {
			$bound   = self::vwv_bound( $state, $record );
			$desired = get_post_meta( $record['id'], '_wp_desired_post_slug', false );
			if ( is_wp_error( $bound ) || ! is_array( $desired ) || 1 !== count( $desired ) || ! is_string( $desired[0] ) || 'vwv-demo-' . $bound[1]['operation'] !== $desired[0] || $desired[0] . '__trashed' !== $post_name ) {
				return self::vwv_error( 'snapshot' );
			}
			$post_name = $desired[0];
		}
		return self::vwv_hash( array( $post_name, $record, $policy, $terms ) );
	}

	/**
	 * Verifies newly created native bytes and the exact fixed example identity.
	 *
	 * Must run outside CAS. Missing/corrupt/unsupported encrypted evidence denies.
	 *
	 * @since 1.0.0
	 * @param string $key Fixed catalog key.
	 * @param array  $row Current receipt.
	 * @param int    $id Observed native file.
	 * @param bool   $retired Whether exact retained retirement bytes are inspected.
	 * @return string|WP_Error Actual immutable baseline digest.
	 */
	private static function vwv_publication( $key, array $row, $id, $retired = false ) {
		$state   = VWV_Admission::vwv_read();
		$record  = VWV_Store::vwv_record( $id );
		$catalog = self::vwv_catalog()[ $key ];
		$bound   = is_wp_error( $state ) || is_wp_error( $record ) ? self::vwv_error( 'publication' ) : self::vwv_bound( $state, $record );
		if ( is_wp_error( $bound ) || $record['title'] !== $catalog['title'] || $record['description'] !== $catalog['description'] || ( $retired ? 'demo_removed' : 'protected' ) !== $record['status'] || ( $state['policies'][ $id ] ?? null ) !== VWV_Policy::vwv_defaults() || $record['owner'] !== $row['owner'] ) {
			return self::vwv_error( 'publication' );
		}
		if ( 'document' === $catalog['kind'] ) {
			$member = $retired ? ( $record['versions'][ $record['current'] ]['members'][0] ?? null ) : VWV_Vault::vwv_current( $id );
			if ( $retired ) {
				if ( ! VWV_Vault::vwv_valid_member( $member ) || ! VWV_Vault::vwv_contained( VWV_Vault::vwv_root() . '/' . $member['path'], VWV_Vault::vwv_root() ) ) {
					return self::vwv_error( 'bytes' );
				}
				$member['absolute_path'] = VWV_Vault::vwv_root() . '/' . $member['path'];
			}
			if ( is_wp_error( $member ) || count( $record['versions'] ) !== 1 || count( $record['versions'][ $record['current'] ]['members'] ?? array() ) !== 1 || $member['original'] !== $row['source'] || $member['name'] !== $catalog['name'] || strlen( $catalog['bytes'] ) !== $member['size'] || hash( 'sha256', $catalog['bytes'] ) !== $member['sha256'] || hash_file( 'sha256', $member['absolute_path'] ) !== $member['sha256'] ) {
				return self::vwv_error( 'bytes' );
			}
		} elseif ( ( $record['versions'] ?? null ) !== array() || '' !== ( $record['current'] ?? null ) || ( $record['integration']['package']['members'] ?? null ) !== $row['definition'] || is_wp_error( VWV_Packages::vwv_validate( $record['integration']['package'] ?? array() ) ) ) {
			return self::vwv_error( 'definition' );
		}
		return self::vwv_snapshot( $record, $state, $retired );
	}

	/**
	 * Reads safe example states and actual owner/editor references.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe status with exact namespace revision.
	 */
	public static function vwv_status() {
		$identity = self::vwv_actor();
		$state    = VWV_Admission::vwv_read();
		$space    = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( is_wp_error( $identity ) || is_wp_error( $space ) ) {
			return is_wp_error( $identity ) ? $identity : $space;
		}
		$output = array();
		foreach ( self::vwv_catalog() as $key => $entry ) {
			$row    = $space['rows'][ $key ] ?? null;
			$status = $row ? $row['status'] : 'missing';
			if ( $row && 'available' === $status ) {
				$record = VWV_Store::vwv_record( $row['file'] );
				$bound  = is_wp_error( $record ) ? $record : self::vwv_bound( $state, $record );
				$digest = is_wp_error( $bound ) ? $bound : self::vwv_snapshot( $record, $state );
				if ( is_wp_error( $digest ) || $digest !== $row['initial'] ) {
					$status = 'changed';
				}
			}
			$output[ $key ] = array(
				'title'  => $entry['title'],
				'status' => $status,
				'file'   => $row ? $row['file'] : 0,
				'owner'  => $row ? $row['owner'] : 0,
			);
		}
		return array(
			'revision' => self::vwv_hash( $space ),
			'examples' => $output,
		);
	}

	/**
	 * Applies a pure exact receipt update without replaying external effects.
	 *
	 * @since 1.0.0
	 * @param string     $key Fixed example key.
	 * @param array|null $before Exact previous row, or null for first reservation.
	 * @param array      $next Next validated row.
	 * @param array      $actor Actual current native manager/session.
	 * @return array|WP_Error Actual committed namespace.
	 */
	private static function vwv_save( $key, $before, array $next, array $actor ) {
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $key, $before, $next, $actor ) {
				$space = self::vwv_namespace( $state );
				if ( is_wp_error( $space ) || self::vwv_actor() !== $actor || ( $space['rows'][ $key ] ?? null ) !== $before ) {
					return self::vwv_error( 'changed' );
				}
				$space['rows'][ $key ] = $next;
				$state['demos']        = $space;
				return is_wp_error( self::vwv_namespace( $state ) ) ? self::vwv_error( 'state' ) : VWV_Reports::vwv_demos_write( $state );
			}
		);
		return is_wp_error( $result ) ? $result : $result['demos'];
	}

	/**
	 * Validates fixed package children and captures explicit immutable selections.
	 *
	 * @since 1.0.0
	 * @param string $key Fixed package key.
	 * @param array  $space Current demo namespace.
	 * @return array|WP_Error Two existing native member rows.
	 */
	private static function vwv_definition( $key, array $space ) {
		$rows = array();
		foreach ( self::vwv_catalog()[ $key ]['children'] as $child => $name ) {
			$row    = $space['rows'][ $child ] ?? null;
			$record = is_array( $row ) ? VWV_Store::vwv_record( $row['file'] ) : self::vwv_error( 'dependency' );
			$state  = VWV_Admission::vwv_read();
			$digest = is_wp_error( $record ) || is_wp_error( $state ) ? self::vwv_error( 'dependency' ) : self::vwv_snapshot( $record, $state );
			if ( ! is_array( $row ) || get_current_user_id() !== $row['owner'] || 'available' !== $row['status'] || is_wp_error( $digest ) || $digest !== $row['initial'] ) {
				return self::vwv_error( 'dependency' );
			}
			$rows[] = array(
				'id'      => bin2hex( random_bytes( 12 ) ),
				'file'    => $row['file'],
				'version' => $record['current'],
				'member'  => $record['versions'][ $record['current'] ]['members'][0]['id'],
				'name'    => $name,
				'title'   => $record['title'],
			);
		}
		return $rows;
	}

	/**
	 * Imports only the fixed missing examples, never resets existing rows.
	 *
	 * @since 1.0.0
	 * @param string $expected_revision Exact status revision from the real form.
	 * @return array|WP_Error Actual safe states, including preserved uncertainty.
	 */
	public static function vwv_import( $expected_revision ) {
		$status = self::vwv_status();
		$actor  = self::vwv_actor();
		if ( is_wp_error( $status ) || is_wp_error( $actor ) || ! is_string( $expected_revision ) || ! hash_equals( $status['revision'], $expected_revision ) ) {
			return self::vwv_error( 'changed' );
		}
		foreach ( self::vwv_catalog() as $key => $entry ) {
			$state = VWV_Admission::vwv_read();
			$space = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
			if ( is_wp_error( $space ) || self::vwv_actor() !== $actor ) {
				return self::vwv_error( 'changed' );
			}
			if ( isset( $space['rows'][ $key ] ) ) {
				if ( $space['rows'][ $key ]['owner'] !== $actor[0] ) {
					return self::vwv_error( 'authority' );
				}
				continue;
			}
			$operation  = bin2hex( random_bytes( 16 ) );
			$definition = 'package' === $entry['kind'] ? self::vwv_definition( $key, $space ) : array();
			if ( is_wp_error( $definition ) ) {
				return $definition;
			}
			$row   = array(
				'operation'  => $operation,
				'owner'      => $actor[0],
				'session'    => $actor[1],
				'status'     => 'creating',
				'source'     => 'document' === $entry['kind'] ? VWV_Vault::vwv_root() . '/incoming/demos/' . $operation . '/' . $entry['name'] : '',
				'definition' => $definition,
				'file'       => 0,
				'initial'    => '',
			);
			$saved = self::vwv_save( $key, null, $row, $actor );
			if ( is_wp_error( $saved ) ) {
				return $saved;
			}
			$handle                      = bin2hex( random_bytes( 16 ) );
			self::$vwv_proofs[ $handle ] = array(
				'key'     => $key,
				'kind'    => $entry['kind'],
				'row'     => $row,
				'actor'   => $actor,
				'expires' => microtime( true ) + 30,
			);
			try {
				$id      = 'document' === $entry['kind'] ? self::vwv_document( $row, $entry, $handle ) : VWV_Package_Host::vwv_create( $definition, $entry['title'], $entry['description'], $handle );
				$initial = is_int( $id ) && $id > 0 ? self::vwv_publication( $key, $row, $id ) : self::vwv_error( 'uncertain' );
				$next    = $row;
				if ( ! is_wp_error( $initial ) ) {
					$next['status']  = 'available';
					$next['file']    = $id;
					$next['initial'] = $initial;
				} else {
					$next['status'] = 'uncertain';
				}
				$saved = self::vwv_save( $key, $row, $next, $actor );
				if ( is_wp_error( $saved ) || is_wp_error( $initial ) ) {
					return self::vwv_error( 'uncertain' );
				}
			} finally {
				unset( self::$vwv_proofs[ $handle ] );
			}
		}
		return self::vwv_status();
	}

	/**
	 * Generates one exclusively owned private source and invokes ordinary import.
	 *
	 * @since 1.0.0
	 * @param array  $row Actual reserved operation.
	 * @param array  $entry Fixed document catalog entry.
	 * @param string $handle Genuine request-local creation handle.
	 * @return int|WP_Error Actual native publication or explicit failure.
	 */
	private static function vwv_document( array $row, array $entry, $handle ) {
		$prepared = VWV_Vault::vwv_prepare();
		$settings = VWV_Store::vwv_settings();
		$allowed  = array_map( 'trim', explode( ',', $settings['allowed_extensions'] ) );
		$root     = VWV_Vault::vwv_root();
		if ( is_wp_error( $prepared ) || strlen( $entry['bytes'] ) > 4096 || strlen( $entry['bytes'] ) > $settings['max_upload_mb'] * 1048576 || ! in_array( pathinfo( $entry['name'], PATHINFO_EXTENSION ), $allowed, true ) ) {
			return self::vwv_error( 'source' );
		}
		$canonical_root = realpath( $root );
		if ( false === $canonical_root ) {
			return self::vwv_error( 'source' );
		}
		foreach ( array( $root . '/incoming', $root . '/incoming/demos', dirname( $row['source'] ) ) as $directory ) {
			if ( is_link( $directory ) || ( ! is_dir( $directory ) && ! wp_mkdir_p( $directory ) ) || false === realpath( $directory ) ) {
				return self::vwv_error( 'source' );
			}
			$resolved = wp_normalize_path( realpath( $directory ) );
			$prefix   = trailingslashit( wp_normalize_path( $canonical_root ) );
			if ( 'Windows' === PHP_OS_FAMILY ) {
				$resolved = strtolower( $resolved );
				$prefix   = strtolower( $prefix );
			}
			if ( ! str_starts_with( $resolved, $prefix ) ) {
				return self::vwv_error( 'source' );
			}
		}
		try {
			$stream = new SplFileObject( $row['source'], 'x+b' );
			if ( $stream->fwrite( $entry['bytes'] ) !== strlen( $entry['bytes'] ) || ! $stream->fflush() ) {
				return self::vwv_error( 'source' );
			}
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'source' );
		} finally {
			unset( $stream );
		}
		if ( ! VWV_Vault::vwv_contained( $row['source'], $root ) || hash_file( 'sha256', $row['source'] ) !== hash( 'sha256', $entry['bytes'] ) ) {
			return self::vwv_error( 'source' );
		}
		return VWV_Vault::vwv_import(
			$row['source'],
			array(
				'owner'       => $row['owner'],
				'title'       => $entry['title'],
				'description' => $entry['description'],
				'policy'      => VWV_Policy::vwv_defaults(),
				'demo_proof'  => $handle,
			)
		);
	}

	/**
	 * Observes exact uncertain native effects without repeating their creation.
	 *
	 * @since 1.0.0
	 * @param string $expected_revision Current safe status revision.
	 * @return array|WP_Error Updated actual observations or explicit failure.
	 */
	public static function vwv_reconcile( $expected_revision ) {
		$status = self::vwv_status();
		$actor  = self::vwv_actor();
		$state  = VWV_Admission::vwv_read();
		$space  = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( is_wp_error( $status ) || is_wp_error( $actor ) || is_wp_error( $space ) || ! is_string( $expected_revision ) || ! hash_equals( $status['revision'], $expected_revision ) ) {
			return self::vwv_error( 'changed' );
		}
		foreach ( $space['rows'] as $key => $row ) {
			if ( $row['owner'] !== $actor[0] || ! in_array( $row['status'], array( 'creating', 'uncertain' ), true ) ) {
				continue;
			}
			$ids = get_posts(
				array(
					'post_type'        => 'vwv_file',
					'post_status'      => 'private',
					'name'             => 'vwv-demo-' . $row['operation'],
					'posts_per_page'   => 2,
					'fields'           => 'ids',
					'suppress_filters' => false,
				)
			);
			if ( count( $ids ) !== 1 ) {
				continue;
			}
			$initial = self::vwv_publication( $key, $row, (int) $ids[0] );
			if ( is_wp_error( $initial ) ) {
				continue;
			}
			$next            = $row;
			$next['status']  = 'available';
			$next['file']    = (int) $ids[0];
			$next['initial'] = $initial;
			if ( is_wp_error( self::vwv_save( $key, $row, $next, $actor ) ) ) {
				return self::vwv_error( 'changed' );
			}
		}
		return self::vwv_status();
	}

	/**
	 * Conservatively preserves a child with any current private package reference.
	 *
	 * @since 1.0.0
	 * @param int $file Exact prospective retired child.
	 * @return bool Whether a reference exists or absence cannot be established.
	 */
	private static function vwv_referenced( $file ) {
		$ids = array();
		for ( $page = 1; $page <= 6; ++$page ) {
			$batch = get_posts(
				array(
					'post_type'        => 'vwv_file',
					'post_status'      => 'private',
					'posts_per_page'   => 100,
					'paged'            => $page,
					'orderby'          => 'ID',
					'order'            => 'ASC',
					'fields'           => 'ids',
					'suppress_filters' => false,
				)
			);
			$ids   = array_merge( $ids, $batch );
			if ( count( $ids ) > 500 ) {
				return true;
			}
			if ( count( $batch ) < 100 ) {
				break;
			}
		}
		foreach ( $ids as $id ) {
			$record = VWV_Store::vwv_record( $id );
			if ( is_wp_error( $record ) ) {
				return true;
			}
			$package = $record['integration']['package'] ?? null;
			if ( null !== $package ) {
				if ( ! is_array( $package ) || is_wp_error( VWV_Packages::vwv_validate( $package ) ) ) {
					return true;
				}
				foreach ( $package['members'] as $member ) {
					if ( $file === $member['file'] ) {
						return true;
					}
				}
			}
		}
		return false;
	}

	/**
	 * Retires only exact unchanged owned examples, retaining every payload byte.
	 *
	 * @since 1.0.0
	 * @param string $expected_revision Current safe status revision.
	 * @return array|WP_Error Actual retained or retired states.
	 */
	public static function vwv_remove( $expected_revision ) {
		$status = self::vwv_status();
		$actor  = self::vwv_actor();
		if ( is_wp_error( $status ) || is_wp_error( $actor ) || ! is_string( $expected_revision ) || ! hash_equals( $status['revision'], $expected_revision ) ) {
			return self::vwv_error( 'changed' );
		}
		foreach ( array_reverse( array_keys( self::vwv_catalog() ) ) as $key ) {
			$state = VWV_Admission::vwv_read();
			$space = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
			$row   = is_wp_error( $space ) ? null : ( $space['rows'][ $key ] ?? null );
			if ( ! is_array( $row ) || 'available' !== $row['status'] || $row['owner'] !== $actor[0] ) {
				continue;
			}
			$record = VWV_Store::vwv_record( $row['file'] );
			$bound  = is_wp_error( $record ) ? $record : self::vwv_bound( $state, $record );
			$digest = is_wp_error( $bound ) ? $bound : self::vwv_publication( $key, $row, $row['file'] );
			if ( is_wp_error( $digest ) || $digest !== $row['initial'] || ( 'document' === self::vwv_catalog()[ $key ]['kind'] && self::vwv_referenced( $row['file'] ) ) ) {
				continue;
			}
			$next           = $row;
			$next['status'] = 'removing';
			$saved          = self::vwv_save( $key, $row, $next, $actor );
			if ( is_wp_error( $saved ) ) {
				return $saved;
			}
			$retired = VWV_Store::vwv_mutate_record(
				$row['file'],
				static function ( $candidate ) use ( $actor, $row, $key ) {
					$current = VWV_Admission::vwv_read();
					if ( is_wp_error( $current ) || self::vwv_actor() !== $actor || is_wp_error( self::vwv_bound( $current, $candidate ) ) || self::vwv_snapshot( $candidate, $current ) !== $row['initial'] || ( 'document' === self::vwv_catalog()[ $key ]['kind'] && self::vwv_referenced( $row['file'] ) ) ) {
						return self::vwv_error( 'changed' );
					}
					return array( 'status' => 'demo_removed' );
				}
			);
			if ( is_wp_error( $retired ) ) {
				self::vwv_save( $key, $next, $row, $actor );
				continue;
			}
			self::$vwv_trash[ $row['file'] ] = array(
				'actor' => $actor,
				'row'   => $next,
			);
			try {
				$trashed = wp_trash_post( $row['file'] );
			} finally {
				unset( self::$vwv_trash[ $row['file'] ] );
			}
			$finished           = $next;
			$finished['status'] = $trashed && 'trash' === get_post_status( $row['file'] ) ? 'removed' : 'uncertain';
			if ( is_wp_error( self::vwv_save( $key, $next, $finished, $actor ) ) ) {
				return self::vwv_error( 'uncertain' );
			}
		}
		return self::vwv_status();
	}

	/**
	 * Restores only exact owned retired examples using retained native bytes.
	 *
	 * Physical verification precedes pure metadata CAS. Partial native effects
	 * stay uncertain and are never replayed by import or reconciliation.
	 *
	 * @since 1.0.0
	 * @param string $expected_revision Current safe status revision.
	 * @return array|WP_Error Actual restored or preserved states.
	 */
	public static function vwv_restore( $expected_revision ) {
		$status = self::vwv_status();
		$actor  = self::vwv_actor();
		if ( is_wp_error( $status ) || is_wp_error( $actor ) || ! is_string( $expected_revision ) || ! hash_equals( $status['revision'], $expected_revision ) ) {
			return self::vwv_error( 'changed' );
		}
		foreach ( self::vwv_catalog() as $key => $entry ) {
			$state = VWV_Admission::vwv_read();
			$space = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
			$row   = is_wp_error( $space ) ? null : ( $space['rows'][ $key ] ?? null );
			if ( ! is_array( $row ) || 'removed' !== $row['status'] || $row['owner'] !== $actor[0] || 'trash' !== get_post_status( $row['file'] ) || self::vwv_referenced( $row['file'] ) ) {
				continue;
			}
			$digest = self::vwv_publication( $key, $row, $row['file'], true );
			if ( is_wp_error( $digest ) || $digest !== $row['initial'] ) {
				continue;
			}
			$next           = $row;
			$next['status'] = 'restoring';
			$saved          = self::vwv_save( $key, $row, $next, $actor );
			if ( is_wp_error( $saved ) ) {
				return $saved;
			}
			self::$vwv_restore[ $row['file'] ] = array(
				'actor' => $actor,
				'row'   => $next,
			);
			try {
				$untrashed = wp_untrash_post( $row['file'] );
			} catch ( Throwable $exception ) {
				$untrashed = false;
			} finally {
				unset( self::$vwv_restore[ $row['file'] ] );
			}
			$restored           = $untrashed && 'private' === get_post_status( $row['file'] ) ? VWV_Store::vwv_mutate_record(
				$row['file'],
				static function ( $candidate ) use ( $actor, $next ) {
					$current = VWV_Admission::vwv_read();
					$bound   = is_wp_error( $current ) ? $current : self::vwv_bound( $current, $candidate );
					if ( self::vwv_actor() !== $actor || is_wp_error( $bound ) || $bound[1] !== $next || 'private' !== get_post_status( $next['file'] ) || 'demo_removed' !== $candidate['status'] || self::vwv_snapshot( $candidate, $current, true ) !== $next['initial'] || self::vwv_referenced( $next['file'] ) ) {
						return self::vwv_error( 'changed' );
					}
					return array( 'status' => 'protected' );
				}
			) : self::vwv_error( 'uncertain' );
			$finished           = $next;
			$finished['status'] = is_wp_error( $restored ) ? 'uncertain' : 'available';
			if ( is_wp_error( self::vwv_save( $key, $next, $finished, $actor ) ) ) {
				return self::vwv_error( 'uncertain' );
			}
		}
		return self::vwv_status();
	}

	/**
	 * Rechecks the exact private request claim without filesystem effects.
	 *
	 * @since 1.0.0
	 * @param int $file Actual native post.
	 * @return bool Whether this request owns its unchanged retired candidate.
	 */
	private static function vwv_restore_claim( $file ) {
		$claim  = self::$vwv_restore[ $file ] ?? null;
		$record = VWV_Store::vwv_record( $file );
		$state  = VWV_Admission::vwv_read();
		$bound  = is_wp_error( $record ) || is_wp_error( $state ) ? self::vwv_error( 'binding' ) : self::vwv_bound( $state, $record );
		return is_array( $claim ) && self::vwv_actor() === $claim['actor'] && ! is_wp_error( $bound ) && $bound[1] === $claim['row'] && 'restoring' === $bound[1]['status'] && 'demo_removed' === $record['status'] && self::vwv_snapshot( $record, $state, true ) === $claim['row']['initial'];
	}

	/**
	 * Rejects generic native untrash for marked examples without an owned claim.
	 *
	 * @since 1.0.0
	 * @param mixed   $check Existing native short-circuit.
	 * @param WP_Post $post Actual native post.
	 * @param string  $previous Native pre-trash status.
	 * @return mixed Existing decision or false for an unauthorized restore.
	 */
	public static function vwv_restore_guard( $check, $post, $previous ) {
		$record = 'vwv_file' === $post->post_type ? VWV_Store::vwv_record( (int) $post->ID ) : self::vwv_error( 'missing' );
		if ( is_wp_error( $record ) || ! isset( $record['integration']['demo'] ) ) {
			return $check;
		}
		return 'private' === $previous && 'trash' === $post->post_status && self::vwv_restore_claim( (int) $post->ID ) ? $check : false;
	}

	/**
	 * Keeps an explicitly authorized native restoration private.
	 *
	 * WordPress otherwise defaults many restored posts to draft. This filter
	 * changes only the current exact marked operation, never ordinary posts.
	 *
	 * @since 1.0.0
	 * @param string $status Existing native target status.
	 * @param int    $file Actual native post.
	 * @param string $previous Native pre-trash status.
	 * @return string Private only for the exact current authorized restoration.
	 */
	public static function vwv_restore_status( $status, $file, $previous ) {
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $record ) || ! isset( $record['integration']['demo'] ) ) {
			return $status;
		}
		return 'private' === $previous && self::vwv_restore_claim( $file ) ? 'private' : 'trash';
	}

	/**
	 * Allows own reversible trash only for an unchanged exact retired candidate.
	 *
	 * @since 1.0.0
	 * @param mixed   $check Existing native short-circuit.
	 * @param WP_Post $post Actual native post.
	 * @param string  $previous Previous native status.
	 * @return mixed Existing decision or false for denied demo trash.
	 */
	public static function vwv_trash_guard( $check, $post, $previous ) {
		$record = 'vwv_file' === $post->post_type ? VWV_Store::vwv_record( (int) $post->ID ) : self::vwv_error( 'missing' );
		if ( is_wp_error( $record ) || ! isset( $record['integration']['demo'] ) ) {
			return $check;
		}
		$claim = self::$vwv_trash[ (int) $post->ID ] ?? null;
		$state = VWV_Admission::vwv_read();
		$bound = is_wp_error( $state ) ? $state : self::vwv_bound( $state, $record );
		return is_array( $claim ) && 'private' === $previous && self::vwv_actor() === $claim['actor'] && ! is_wp_error( $bound ) && $bound[1] === $claim['row'] && 'demo_removed' === $record['status'] && self::vwv_snapshot( $record, $state, true ) === $claim['row']['initial'] && ( 'package' === self::vwv_catalog()[ $bound[0] ]['kind'] || ! self::vwv_referenced( (int) $post->ID ) ) ? $check : false;
	}

	/**
	 * Prevents physical/native permanent deletion of retained marked examples.
	 *
	 * @since 1.0.0
	 * @param mixed   $check Previous native short-circuit.
	 * @param WP_Post $post Actual native post.
	 * @return mixed False for marked examples; ordinary decision otherwise.
	 */
	public static function vwv_delete_guard( $check, $post ) {
		$record = 'vwv_file' === $post->post_type ? VWV_Store::vwv_record( (int) $post->ID ) : self::vwv_error( 'missing' );
		return ! is_wp_error( $record ) && isset( $record['integration']['demo'] ) ? false : $check;
	}

	/**
	 * Renders useful fixed controls within the existing Tools destination.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_render() {
		$status = self::vwv_status();
		if ( is_wp_error( $status ) ) {
			return;
		}
		echo '<section class="vwv-panel"><h3>' . esc_html__( 'Demo examples', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Import four private examples for your account. Existing files and settings are preserved. Importing examples does not email anyone.', 'vaultweave' ) . '</p><ul class="vwv-record-list">';
		$labels = array(
			'missing'   => __( 'Not imported', 'vaultweave' ),
			'creating'  => __( 'Creating — review before retry', 'vaultweave' ),
			'available' => __( 'Available', 'vaultweave' ),
			'changed'   => __( 'Changed — preserved', 'vaultweave' ),
			'uncertain' => __( 'Needs review', 'vaultweave' ),
			'restoring' => __( 'Restore needs review', 'vaultweave' ),
			'removing'  => __( 'Removal needs review', 'vaultweave' ),
			'removed'   => __( 'Removed — recovery bytes retained', 'vaultweave' ),
		);
		foreach ( $status['examples'] as $row ) {
			echo '<li><strong>' . esc_html( $row['title'] ) . '</strong><span>' . esc_html( $labels[ $row['status'] ] ) . '</span>';
			if ( $row['file'] && 'removed' !== $row['status'] ) {
				echo '<a href="' . esc_url(
					add_query_arg(
						array(
							'page'   => 'vwv-files',
							'vwv_id' => $row['file'],
						),
						admin_url( 'admin.php' )
					)
				) . '">' . esc_html__( 'Manage file', 'vaultweave' ) . '</a>';
			}
			if ( 'available' === $row['status'] && is_callable( array( 'VWV_Frontend', 'vwv_render' ) ) && is_callable( array( 'VWV_Frontend', 'vwv_allowed_html' ) ) ) {
				echo '<details><summary>' . esc_html__( 'Preview example', 'vaultweave' ) . '</summary>' . wp_kses( VWV_Frontend::vwv_render( 'file', array( 'id' => $row['file'] ) ), VWV_Frontend::vwv_allowed_html() ) . '</details>';
			}
			echo '</li>';
		}
		echo '</ul><p>' . esc_html__( 'The examples appear in your protected library. Use the existing file shortcode with its file ID to view a private document or the package download controls. Existing access requirements still apply.', 'vaultweave' ) . '</p>';
		foreach ( array(
			'import'    => __( 'Import examples', 'vaultweave' ),
			'reconcile' => __( 'Review interrupted import', 'vaultweave' ),
			'remove'    => __( 'Remove untouched examples', 'vaultweave' ),
			'restore'   => __( 'Restore untouched examples', 'vaultweave' ),
		) as $operation => $label ) {
			echo '<form class="vwv-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="vwv_demos"><input type="hidden" name="vwv_operation" value="' . esc_attr( $operation ) . '"><input type="hidden" name="vwv_revision" value="' . esc_attr( $status['revision'] ) . '"><input type="hidden" name="vwv_nonce" value="' . esc_attr( wp_create_nonce( 'vwv_demos_' . $operation . '_' . $status['revision'] ) ) . '"><button class="vwv-button vwv-button-secondary" type="submit"' . ( 'remove' === $operation ? ' data-vwv-confirm="' . esc_attr__( 'Remove only untouched examples? Changed files, referenced children and all recovery bytes will be preserved.', 'vaultweave' ) . '"' : '' ) . '>' . esc_html( $label ) . '</button></form>';
		}
		echo '</section>';
	}

	/**
	 * Executes only genuine nonce-bound authenticated POST demo controls.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_handle() {
		$operation = filter_input( INPUT_POST, 'vwv_operation', FILTER_UNSAFE_RAW );
		$revision  = filter_input( INPUT_POST, 'vwv_revision', FILTER_UNSAFE_RAW );
		$nonce     = filter_input( INPUT_POST, 'vwv_nonce', FILTER_UNSAFE_RAW );
		$method    = filter_input( INPUT_SERVER, 'REQUEST_METHOD', FILTER_UNSAFE_RAW );
		if ( 'POST' !== $method || ! is_string( $operation ) || ! in_array( $operation, array( 'import', 'remove', 'reconcile', 'restore' ), true ) || ! is_string( $revision ) || ! preg_match( '/^[a-f0-9]{64}$/D', $revision ) || ! is_string( $nonce ) || ! wp_verify_nonce( $nonce, 'vwv_demos_' . $operation . '_' . $revision ) || is_wp_error( self::vwv_actor() ) ) {
			wp_die( esc_html__( 'The example request is invalid or no longer authorized.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$result = 'import' === $operation ? self::vwv_import( $revision ) : ( 'remove' === $operation ? self::vwv_remove( $revision ) : ( 'restore' === $operation ? self::vwv_restore( $revision ) : self::vwv_reconcile( $revision ) ) );
		set_transient(
			'vwv_feedback_' . get_current_user_id(),
			array(
				'type'    => is_wp_error( $result ) ? 'error' : 'success',
				'message' => is_wp_error( $result ) ? $result->get_error_message() : __( 'Example records were checked. Review their current status in Tools; changed files, referenced children and recovery bytes are preserved.', 'vaultweave' ),
			),
			MINUTE_IN_SECONDS
		);
		wp_safe_redirect( add_query_arg( 'page', 'vwv-tools', admin_url( 'admin.php' ) ) );
		exit;
	}
}
