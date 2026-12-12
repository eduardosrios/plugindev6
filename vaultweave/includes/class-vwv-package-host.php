<?php
/**
 * Native package editing and private request-scoped archive composition.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Composes existing Policy, Packages and Store without granting new authority.
 *
 * @since 1.0.0
 */
final class VWV_Package_Host {

	/**
	 * Exact synchronous current request, never persisted or returned to browsers.
	 *
	 * @var array|null
	 */
	private static $vwv_scope = null;

	/**
	 * Connects the existing Files editor and trusted package resolvers.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_register() {
		add_action( 'vwv_admin_file_library', array( __CLASS__, 'vwv_controls' ) );
		add_action( 'admin_post_vwv_package', array( __CLASS__, 'vwv_handle' ) );
		VWV_Packages::vwv_set_context( array( __CLASS__, 'vwv_context' ) );
		VWV_Packages::vwv_set_session( array( __CLASS__, 'vwv_session' ) );
		VWV_Packages::vwv_set_boundary( array( 'VWV_Storage_Boundary', 'vwv_package_certificate' ) );
	}

	/**
	 * Returns a customer-safe unavailable result without local details.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable internal category.
	 * @return WP_Error Explicit failure, never a simulated success.
	 */
	private static function vwv_error( $reason ) {
		return new WP_Error( 'vwv_package_host_' . $reason, __( 'The package could not be used or changed safely. Refresh the current file and verify its access requirements.', 'vaultweave' ) );
	}

	/**
	 * Binds an actual signed-in native account session for management.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Current actor and private session digest.
	 */
	private static function vwv_actor() {
		$actor = get_current_user_id();
		$token = wp_get_session_token();
		if ( $actor < 1 || ! get_userdata( $actor ) || ! is_string( $token ) || '' === $token ) {
			return self::vwv_error( 'session' );
		}
		return array( $actor, hash_hmac( 'sha256', $token, wp_salt( 'nonce' ) ) );
	}

	/**
	 * Checks current native management permission for an exact metadata record.
	 *
	 * @since 1.0.0
	 * @param array $record Fresh Store candidate, including native owner.
	 * @param array $identity Captured actual actor and session.
	 * @return bool Whether the same actual native manager or owner may edit.
	 */
	private static function vwv_manage( array $record, array $identity ) {
		return 'private' === get_post_status( $record['id'] ?? 0 ) && self::vwv_actor() === $identity && ( user_can( $identity[0], 'manage_vwv' ) || ( ( $record['owner'] ?? null ) === $identity[0] && user_can( $identity[0], 'manage_own_vwv' ) ) );
	}

	/**
	 * Validates native child references and captures source metadata identities.
	 *
	 * No file I/O or effects occur, including when called from a Store CAS.
	 *
	 * @since 1.0.0
	 * @param array $definition Validated ordered package definition.
	 * @param int   $package Parent ID, or zero before creation.
	 * @param array $identity Actual native management identity.
	 * @return array|WP_Error Exact source record digests or denial.
	 */
	private static function vwv_sources( array $definition, $package, array $identity ) {
		$identities = array();
		$resolved   = array();
		foreach ( $definition['members'] as $entry ) {
			$child = VWV_Store::vwv_record( $entry['file'] );
			if ( $entry['file'] === $package || is_wp_error( $child ) || ! self::vwv_manage( $child, $identity ) || 'protected' !== ( $child['status'] ?? null ) || isset( $child['integration']['package'] ) ) {
				return self::vwv_error( 'source' );
			}
			$version = '' === $entry['version'] ? ( $child['current'] ?? '' ) : $entry['version'];
			$native  = $child['versions'][ $version ] ?? null;
			$members = is_array( $native ) ? ( $native['members'] ?? null ) : null;
			if ( ! is_array( $members ) || ! $members || ! array_is_list( $members ) ) {
				return self::vwv_error( 'version' );
			}
			$found = '' === $entry['member'];
			foreach ( $members as $member ) {
				if ( ! is_array( $member ) || ! VWV_Vault::vwv_valid_member( $member ) ) {
					return self::vwv_error( 'member' );
				}
				$found = $found || $entry['member'] === $member['id'];
			}
			if ( ! $found ) {
				return self::vwv_error( 'member' );
			}
			$selected = '' === $entry['member'] ? $members[0]['id'] : $entry['member'];
			$key      = $entry['file'] . ':' . $version . ':' . $selected;
			if ( isset( $resolved[ $key ] ) ) {
				return self::vwv_error( 'duplicate_source' );
			}
			$resolved[ $key ]           = true;
			$identities[ $entry['id'] ] = hash( 'sha256', wp_json_encode( $child ) );
		}
		return $identities;
	}

	/**
	 * Normalizes typed editor rows, generating new IDs only outside a CAS.
	 *
	 * @since 1.0.0
	 * @param array $rows Ordered already-unslashed rows.
	 * @return array|WP_Error Exact validated definition, or invalid input.
	 */
	private static function vwv_definition( array $rows ) {
		if ( ! array_is_list( $rows ) || ! $rows || count( $rows ) > 100 ) {
			return self::vwv_error( 'rows' );
		}
		$members = array();
		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) || array_diff( array_keys( $row ), array( 'id', 'file', 'version', 'member', 'name', 'title' ) ) || ! is_int( $row['file'] ?? null ) || $row['file'] < 1 ) {
				return self::vwv_error( 'row' );
			}
			foreach ( array( 'id', 'version', 'member', 'name', 'title' ) as $field ) {
				if ( ! is_string( $row[ $field ] ?? null ) ) {
					return self::vwv_error( 'row' );
				}
			}
			if ( '' === $row['id'] ) {
				$row['id'] = bin2hex( random_bytes( 12 ) );
			}
			$row['name']  = sanitize_text_field( $row['name'] );
			$row['title'] = sanitize_text_field( $row['title'] );
			$members[]    = $row;
		}
		return VWV_Packages::vwv_validate(
			array(
				'schema'   => 1,
				'revision' => bin2hex( random_bytes( 16 ) ),
				'members'  => $members,
			)
		);
	}

	/**
	 * Saves or explicitly detaches a definition against its exact revision.
	 *
	 * Omitted integrations and every child byte/history/Policy remain unchanged.
	 * An empty row list explicitly detaches the definition, never the children.
	 *
	 * @since 1.0.0
	 * @param int    $package Actual existing file ID.
	 * @param array  $submitted Typed ordered member rows; empty means detach.
	 * @param string $expected_revision Current definition revision, or empty if absent.
	 * @return array|WP_Error Actual updated Store record or conflict/denial.
	 */
	public static function vwv_save( $package, array $submitted, $expected_revision ) {
		$identity = self::vwv_actor();
		$record   = is_int( $package ) && $package > 0 ? VWV_Store::vwv_record( $package ) : self::vwv_error( 'id' );
		if ( is_wp_error( $identity ) || is_wp_error( $record ) || ! self::vwv_manage( $record, $identity ) || ! is_string( $expected_revision ) || ( '' !== $expected_revision && ! preg_match( '/^[a-f0-9]{32}$/D', $expected_revision ) ) || ! array_is_list( $submitted ) ) {
			return self::vwv_error( 'authority' );
		}
		$definition = $submitted ? self::vwv_definition( $submitted ) : null;
		$sources    = is_array( $definition ) ? self::vwv_sources( $definition, $package, $identity ) : array();
		if ( is_wp_error( $definition ) || is_wp_error( $sources ) ) {
			return is_wp_error( $definition ) ? $definition : $sources;
		}
		return VWV_Store::vwv_mutate_record(
			$package,
			static function ( $candidate ) use ( $identity, $expected_revision, $definition, $sources, $package ) {
				$current = $candidate['integration']['package'] ?? null;
				if ( ! self::vwv_manage( $candidate, $identity ) || 'protected' !== ( $candidate['status'] ?? null ) || ( null !== $current && ( ! is_array( $current ) || is_wp_error( VWV_Packages::vwv_validate( $current ) ) ) ) || ( $current['revision'] ?? '' ) !== $expected_revision || ( null !== $definition && self::vwv_sources( $definition, $package, $identity ) !== $sources ) ) {
					return self::vwv_error( 'changed' );
				}
				$integration = $candidate['integration'] ?? array();
				if ( ! is_array( $integration ) ) {
					return self::vwv_error( 'state' );
				}
				unset( $integration['package_archives'] );
				if ( null === $definition ) {
					unset( $integration['package'] );
				} else {
					$integration['package'] = $definition;
				}
				return array( 'integration' => $integration );
			}
		);
	}

	/**
	 * Creates a separate native parent, keeping interrupted creation pending.
	 *
	 * Native post creation, metadata initialization and Policy are separate
	 * durable operations; failures never pretend these form one transaction.
	 *
	 * @since 1.0.0
	 * @param array  $submitted Typed ordered source rows.
	 * @param string $title Plain package title, at most160 bytes.
	 * @param string $description Plain description, at most5000 bytes.
	 * @param string $demo_proof Optional. Genuine private example operation handle. Default empty.
	 * @return int|WP_Error Actual protected parent ID or explicit failure.
	 */
	public static function vwv_create( array $submitted, $title, $description, $demo_proof = '' ) {
		$demo = '' !== $demo_proof && class_exists( 'VWV_Demos' ) ? VWV_Demos::vwv_operation_current( $demo_proof, 'package' ) : array();
		if ( ! is_string( $demo_proof ) || ( '' !== $demo_proof && ( ! $demo || is_wp_error( $demo ) || $submitted !== $demo['definition'] || $title !== $demo['title'] || $description !== $demo['description'] ) ) ) {
			return self::vwv_error( 'demo' );
		}
		$identity = self::vwv_actor();
		if ( is_wp_error( $identity ) || ( ! user_can( $identity[0], 'manage_vwv' ) && ( ! user_can( $identity[0], 'upload_vwv' ) || ! user_can( $identity[0], 'manage_own_vwv' ) ) ) || ! is_string( $title ) || '' === trim( $title ) || strlen( $title ) > 160 || ! is_string( $description ) || strlen( $description ) > 5000 ) {
			return self::vwv_error( 'create' );
		}
		$title = sanitize_text_field( $title );
		if ( '' === $title ) {
			return self::vwv_error( 'create_title' );
		}
		$definition = self::vwv_definition( $submitted );
		$sources    = is_array( $definition ) ? self::vwv_sources( $definition, 0, $identity ) : $definition;
		if ( is_wp_error( $sources ) ) {
			return $sources;
		}
		$id = wp_insert_post(
			wp_slash(
				array(
					'post_name'    => $demo ? $demo['locator'] : '',
					'post_type'    => 'vwv_file',
					'post_status'  => 'private',
					'post_author'  => $identity[0],
					'post_title'   => sanitize_text_field( $title ),
					'post_content' => sanitize_textarea_field( $description ),
				)
			),
			true
		);
		if ( is_wp_error( $id ) || ! is_int( $id ) || $id < 1 ) {
			return self::vwv_error( 'create_post' );
		}
		$initial = array(
			'schema'      => 1,
			'status'      => 'pending',
			'versions'    => array(),
			'current'     => '',
			'integration' => array( 'package' => $definition ),
		);
		if ( $demo ) {
			$initial['integration']['demo'] = $demo['marker'];
		}
		if ( ! add_post_meta( $id, '_vwv_record', wp_slash( $initial ), true ) || self::vwv_actor() !== $identity ) {
			return self::vwv_error( 'create_pending' );
		}
		$policy = VWV_Policy::vwv_update( $id, VWV_Policy::vwv_defaults(), $identity[0] );
		if ( is_wp_error( $policy ) ) {
			return self::vwv_error( 'create_policy' );
		}
		$result = VWV_Store::vwv_mutate_record(
			$id,
			static function ( $candidate ) use ( $identity, $definition, $sources, $id, $policy, $demo, $demo_proof ) {
				$state = VWV_Admission::vwv_read();
				if ( ! self::vwv_manage( $candidate, $identity ) || $candidate['owner'] !== $identity[0] || 'pending' !== $candidate['status'] || ( $candidate['integration']['package'] ?? null ) !== $definition || ( $candidate['versions'] ?? null ) !== array() || ( $candidate['current'] ?? null ) !== '' || is_wp_error( $state ) || ( $state['policies'][ $id ] ?? null ) !== $policy || self::vwv_sources( $definition, $id, $identity ) !== $sources ) {
					return self::vwv_error( 'create_changed' );
				}
				if ( $demo && ( VWV_Demos::vwv_operation_current( $demo_proof, 'package' ) !== $demo || ( $candidate['integration']['demo'] ?? null ) !== $demo['marker'] || $candidate['owner'] !== $demo['owner'] ) ) {
					return self::vwv_error( 'demo' );
				}
				return array( 'status' => 'protected' );
			}
		);
		return is_wp_error( $result ) ? $result : $id;
	}

	/**
	 * Issues or reads package-only guest continuity, never an access proof.
	 *
	 * Actual native TLS is mandatory. Browser forwarded headers are ignored.
	 *
	 * @since 1.0.0
	 * @param int $package Exact existing package ID.
	 * @return string|WP_Error Private continuity digest or unavailable.
	 */
	public static function vwv_guest_session( $package ) {
		if ( ! is_int( $package ) || $package < 1 || 0 !== get_current_user_id() || ! is_ssl() || is_wp_error( VWV_Store::vwv_record( $package ) ) ) {
			return self::vwv_error( 'guest' );
		}
		$current = self::vwv_cookie( $package );
		if ( ! is_wp_error( $current ) ) {
			return $current;
		}
		if ( headers_sent() ) {
			return self::vwv_error( 'guest_headers' );
		}
		$value  = bin2hex( random_bytes( 32 ) ) . '.' . ( time() + 3600 );
		$mac    = hash_hmac( 'sha256', home_url( '/' ) . ':' . $package . ':' . $value, wp_salt( 'nonce' ) );
		$cookie = $value . '.' . $mac;
		if ( ! setcookie(
			'vwv_package_' . $package,
			$cookie,
			array(
				'expires'  => time() + 3600,
				'path'     => '/',
				'secure'   => true,
				'httponly' => true,
				'samesite' => 'Strict',
			)
		) ) {
			return self::vwv_error( 'guest_cookie' );
		}
		// Read the exact cookie issued by this server for the remaining request.
		$_COOKIE[ 'vwv_package_' . $package ] = $cookie;
		return self::vwv_cookie( $package );
	}

	/**
	 * Reads one exact native signed cookie without effects or proof creation.
	 *
	 * @since 1.0.0
	 * @param int $package Exact package ID.
	 * @return string|WP_Error Site/package-bound current cookie digest.
	 */
	private static function vwv_cookie( $package ) {
		$name  = 'vwv_package_' . $package;
		$value = isset( $_COOKIE[ $name ] ) && is_string( $_COOKIE[ $name ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ $name ] ) ) : '';
		if ( ! is_ssl() || ! preg_match( '/^([a-f0-9]{64})\.([1-9][0-9]{9})\.([a-f0-9]{64})$/D', $value, $parts ) || (int) $parts[2] < time() || (int) $parts[2] > time() + 3600 || ! hash_equals( hash_hmac( 'sha256', home_url( '/' ) . ':' . $package . ':' . $parts[1] . '.' . $parts[2], wp_salt( 'nonce' ) ), $parts[3] ) ) {
			return self::vwv_error( 'guest_cookie' );
		}
		return hash_hmac( 'sha256', $value, wp_salt( 'nonce' ) );
	}

	/**
	 * Returns only the genuine current session inside an active trusted scope.
	 *
	 * @since 1.0.0
	 * @param int $package Exact package ID.
	 * @param int $actor Actual current user, zero for guest.
	 * @return string|WP_Error Exact current scope session or denial.
	 */
	public static function vwv_session( $package, $actor ) {
		$scope = self::$vwv_scope;
		if ( ! is_array( $scope ) || $scope['package'] !== $package || $scope['actor'] !== $actor || get_current_user_id() !== $actor ) {
			return self::vwv_error( 'scope' );
		}
		$native    = $actor ? self::vwv_actor() : self::vwv_cookie( $package );
		$user      = $actor ? get_userdata( $actor ) : false;
		$recipient = $user ? array( $user->display_name, $user->user_email ) : array();
		if ( $native !== $scope['native'] || $recipient !== $scope['recipient'] ) {
			return self::vwv_error( 'session_changed' );
		}
		return $scope['session'];
	}

	/**
	 * Runs trusted synchronous Delivery composition with independent sealed proofs.
	 *
	 * Main verifies each token before constructing these Policy contexts. This
	 * factory validates their seals/current Policy, never browser proof flags.
	 *
	 * @since 1.0.0
	 * @param int      $package Current package ID.
	 * @param array    $selection Empty for all, otherwise unique native entry IDs.
	 * @param array    $contexts Exact file ID to request-local sealed Policy context.
	 * @param callable $consume Synchronous callback; handles must not escape it.
	 * @return mixed Callback result, or WP_Error without callback execution.
	 */
	public static function vwv_with_request( $package, array $selection, array $contexts, callable $consume ) {
		if ( ! is_int( $package ) || $package < 1 ) {
			return self::vwv_error( 'id' );
		}
		$actor      = get_current_user_id();
		$native     = $actor ? self::vwv_actor() : self::vwv_cookie( $package );
		$record     = is_int( $package ) && $package > 0 ? VWV_Store::vwv_record( $package ) : self::vwv_error( 'id' );
		$definition = is_array( $record ) && is_array( $record['integration']['package'] ?? null ) ? VWV_Packages::vwv_validate( $record['integration']['package'] ) : self::vwv_error( 'definition' );
		if ( is_wp_error( $native ) || is_wp_error( $definition ) || 'protected' !== ( $record['status'] ?? null ) || ! array_is_list( $selection ) || count( $selection ) > 100 || count( $selection ) !== count( array_unique( $selection, SORT_REGULAR ) ) ) {
			return self::vwv_error( 'request' );
		}
		foreach ( $selection as $entry ) {
			if ( ! is_string( $entry ) || ! preg_match( '/^[a-f0-9]{24}$/D', $entry ) ) {
				return self::vwv_error( 'selection' );
			}
		}
		$selected = array();
		$files    = array( $package );
		foreach ( $definition['members'] as $entry ) {
			if ( ! $selection || in_array( $entry['id'], $selection, true ) ) {
				$selected[] = $entry['id'];
				$files[]    = $entry['file'];
			}
		}
		$files = array_values( array_unique( $files ) );
		sort( $files, SORT_NUMERIC );
		if ( ! $selected || ( $selection && count( $selected ) !== count( $selection ) ) || count( $contexts ) !== count( $files ) ) {
			return self::vwv_error( 'selection' );
		}
		$claims = array();
		foreach ( $files as $file ) {
			$context = $contexts[ $file ] ?? null;
			if ( ! is_array( $context ) || ( $context['claims']['file'] ?? null ) !== $file || ( $context['claims']['user'] ?? null ) !== $actor || true !== VWV_Policy::vwv_visible( $file, $actor ) || true !== VWV_Policy::vwv_check( $file, $actor, $context ) ) {
				return self::vwv_error( 'context' );
			}
			$claims[ $file ] = $context['claims'];
		}
		$user    = $actor ? get_userdata( $actor ) : false;
		$binding = array( $native, $package, $selected, $definition['revision'], $claims, $user ? array( $user->display_name, $user->user_email ) : array() );
		$scope   = array(
			'package'    => $package,
			'actor'      => $actor,
			'native'     => $native,
			'recipient'  => $user ? array( $user->display_name, $user->user_email ) : array(),
			'session'    => hash_hmac( 'sha256', wp_json_encode( $binding ), wp_salt( 'nonce' ) ),
			'selection'  => $selected,
			'definition' => $definition,
			'contexts'   => $contexts,
		);
		if ( null !== self::$vwv_scope ) {
			return self::vwv_error( 'nested' );
		}
		$scope['bot_frame'] = new stdClass();
		self::$vwv_scope    = $scope;
		try {
			return call_user_func( $consume );
		} finally {
			self::$vwv_scope = null;
		}
	}

	/**
	 * Resolves independent exact parent/child contexts for the existing engine.
	 *
	 * @since 1.0.0
	 * @param int $package Exact parent ID.
	 * @param int $child Exact selected child ID.
	 * @param int $actor Actual current user.
	 * @return array|WP_Error Current scope binding or denial.
	 */
	public static function vwv_context( $package, $child, $actor ) {
		$session = self::vwv_session( $package, $actor );
		$scope   = self::$vwv_scope;
		$record  = VWV_Store::vwv_record( $package );
		if ( is_wp_error( $session ) || ! is_array( $record ) || ! isset( $scope['contexts'][ $package ], $scope['contexts'][ $child ] ) || ( $record['integration']['package'] ?? null ) !== $scope['definition'] || true !== VWV_Policy::vwv_check( $package, $actor, $scope['contexts'][ $package ] ) || true !== VWV_Policy::vwv_check( $child, $actor, $scope['contexts'][ $child ] ) ) {
			return self::vwv_error( 'context_changed' );
		}
		return array(
			'session' => $session,
			'package' => $scope['contexts'][ $package ],
			'member'  => $scope['contexts'][ $child ],
		);
	}

	/**
	 * Uses a current authorized private descriptor or stores one new derivative.
	 *
	 * Capacity is eight descriptors with a3600-second TTL. Replacing expired
	 * metadata never deletes bytes or releases an existing stream/reservation.
	 *
	 * @since 1.0.0
	 * @param int   $package Exact parent ID.
	 * @param array $selection Requested ordered subset, empty for all.
	 * @return array|WP_Error Actual internal sealed archive, never a credential.
	 */
	public static function vwv_archive( $package, array $selection = array() ) {
		$scope = self::$vwv_scope;
		if ( ! is_array( $scope ) || $scope['package'] !== $package || ( $selection && $selection !== $scope['selection'] ) || is_wp_error( self::vwv_session( $package, $scope['actor'] ) ) ) {
			return self::vwv_error( 'scope' );
		}
		$record = VWV_Store::vwv_record( $package );
		$cache  = is_array( $record ) ? ( $record['integration']['package_archives'] ?? array() ) : null;
		if ( ! is_array( $cache ) || count( $cache ) > 8 ) {
			return self::vwv_error( 'cache_state' );
		}
		$key = hash( 'sha256', wp_json_encode( array( $scope['session'], home_url( '/' ) ) ) );
		$hit = $cache[ $key ] ?? null;
		if ( is_array( $hit ) && is_int( $hit['created'] ?? null ) && $hit['created'] <= time() && $hit['created'] >= time() - 3600 && ! is_wp_error( VWV_Packages::vwv_authorize( $hit, $scope['actor'] ) ) ) {
			return $hit;
		}
		$active = 0;
		foreach ( $cache as $entry ) {
			if ( ! is_array( $entry ) || ! is_int( $entry['created'] ?? null ) || $entry['created'] > time() ) {
				return self::vwv_error( 'cache_state' );
			}
			if ( $entry['created'] >= time() - 3600 ) {
				++$active;
			}
		}
		if ( ! isset( $cache[ $key ] ) && $active >= 8 ) {
			return self::vwv_error( 'cache_capacity' );
		}
		$archive = VWV_Packages::vwv_build( $package, $scope['actor'], $scope['selection'] );
		if ( is_wp_error( $archive ) ) {
			return $archive;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		if ( ! is_callable( array( 'VWV_Policy', 'vwv_with_entitlements' ) ) ) {
			return self::vwv_error( 'entitlements_unavailable' );
		}
		$targets = array();
		foreach ( array_keys( $scope['contexts'] ) as $file ) {
			$targets[] = array(
				'file' => $file,
				'user' => $scope['actor'],
			);
		}
		$saved = VWV_Policy::vwv_with_entitlements(
			$state,
			$targets,
			static function () use ( $package, $scope, $key, $archive ) {
				return VWV_Store::vwv_mutate_record(
					$package,
					static function ( $candidate ) use ( $scope, $key, $archive, $package ) {
						if ( ( $candidate['integration']['package'] ?? null ) !== $scope['definition'] || is_wp_error( self::vwv_session( $package, $scope['actor'] ) ) || ! self::vwv_cache_current( $candidate, $archive, $scope ) ) {
							return self::vwv_error( 'cache_changed' );
						}
						$integration = $candidate['integration'] ?? array();
						$entries     = $integration['package_archives'] ?? array();
						if ( ! is_array( $entries ) || count( $entries ) > 8 ) {
							return self::vwv_error( 'cache_state' );
						}
						foreach ( $entries as $entry_key => $entry ) {
							if ( ! is_string( $entry_key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $entry_key ) || ! is_array( $entry ) || ! is_int( $entry['created'] ?? null ) || $entry['created'] > time() ) {
								return self::vwv_error( 'cache_state' );
							}
							if ( $entry['created'] < time() - 3600 ) {
								unset( $entries[ $entry_key ] );
							}
						}
						if ( ! isset( $entries[ $key ] ) && count( $entries ) >= 8 ) {
							return self::vwv_error( 'cache_capacity' );
						}
						$entries[ $key ]                 = $archive;
						$integration['package_archives'] = $entries;
						return array( 'integration' => $integration );
					}
				);
			}
		);
		if ( is_wp_error( $saved ) || is_wp_error( VWV_Packages::vwv_authorize( $archive, $scope['actor'] ) ) ) {
			return self::vwv_error( 'cache_changed' );
		}
		return $archive;
	}


	/**
	 * Rechecks source metadata and current Policy without byte I/O in a CAS.
	 *
	 * @since 1.0.0
	 * @param array $candidate Fresh parent Store candidate.
	 * @param array $archive Existing verified descriptor.
	 * @param array $scope Trusted synchronous request.
	 * @return bool Whether the current metadata still describes this archive.
	 */
	private static function vwv_cache_current( array $candidate, array $archive, array $scope ) {
		if ( hash( 'sha256', wp_json_encode( array( $candidate['integration']['package'] ?? null, $candidate['owner'] ?? null, $candidate['status'] ?? null ) ) ) !== $archive['fingerprint'] ) {
			return false;
		}
		foreach ( $scope['contexts'] as $file => $context ) {
			if ( true !== VWV_Policy::vwv_check( $file, $scope['actor'], $context ) ) {
				return false;
			}
		}
		foreach ( $archive['sources'] as $source ) {
			$child = VWV_Store::vwv_record( $source['file'] );
			if ( ! is_array( $child ) || hash(
				'sha256',
				wp_json_encode(
					array(
						'owner'   => $child['owner'] ?? null,
						'status'  => $child['status'] ?? null,
						'current' => $child['current'] ?? null,
						'version' => $child['versions'][ $source['version'] ] ?? null,
						'package' => $child['integration']['package'] ?? null,
					)
				)
			) !== $source['record'] ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Renders a labeled native field in the existing Files design.
	 *
	 * @since 1.0.0
	 * @param string $name Native field name.
	 * @param string $label Customer label.
	 * @param string $value Current safe plain value.
	 * @param string $type Optional. Native input type. Default text.
	 */
	private static function vwv_field( $name, $label, $value, $type = 'text' ) {
		$id = wp_unique_id( 'vwv-package-field-' );
		echo '<div class="vwv-field"><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label><input id="' . esc_attr( $id ) . '" type="' . esc_attr( $type ) . '" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '"></div>';
	}

	/**
	 * Renders actual ordered package editing beside existing file management.
	 *
	 * @since 1.0.0
	 * @param int $file Exact current editor file ID.
	 */
	public static function vwv_controls( $file ) {
		$identity = self::vwv_actor();
		$record   = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $identity ) || is_wp_error( $record ) || ! self::vwv_manage( $record, $identity ) ) {
			return;
		}
		$definition = $record['integration']['package'] ?? null;
		if ( null !== $definition && ( ! is_array( $definition ) || is_wp_error( VWV_Packages::vwv_validate( $definition ) ) ) ) {
			echo '<p class="vwv-notice vwv-notice-error">' . esc_html__( 'The saved package definition needs an authorized repair.', 'vaultweave' ) . '</p>';
			return;
		}
		$existing = null !== $definition;
		$revision = $existing ? $definition['revision'] : '';
		$rows     = $existing ? $definition['members'] : array(
			array(
				'id'      => '',
				'file'    => $file,
				'version' => '',
				'member'  => '',
				'name'    => 'file-' . $file,
				'title'   => $record['title'],
			),
		);
		echo '<section class="vwv-panel" id="vwv-package-editor"><h3>' . esc_html__( 'Package files', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Keep an ordered selection of protected files in a private ZIP. Every selected file keeps its own access rules, passwords and download limits. Creating a package preserves the source files.', 'vaultweave' ) . '</p><form class="vwv-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="vwv_package"><input type="hidden" name="vwv_operation" value="' . esc_attr( $existing ? 'save' : 'create' ) . '"><input type="hidden" name="vwv_id" value="' . esc_attr( $file ) . '"><input type="hidden" name="vwv_revision" value="' . esc_attr( $revision ) . '">';
		wp_nonce_field( 'vwv_package_' . ( $existing ? 'save' : 'create' ) . '_' . $file . '_' . $revision, 'vwv_package_nonce_' . ( $existing ? 'save' : 'create' ) );
		if ( ! $existing ) {
			self::vwv_field( 'vwv_title', __( 'New package title', 'vaultweave' ), __( 'Private package', 'vaultweave' ) );
			self::vwv_field( 'vwv_description', __( 'Package description', 'vaultweave' ), '' );
		}
		echo '<p class="vwv-help">' . esc_html__( 'Use file IDs from Files. Rows are saved in this order; leave unused file IDs blank. Empty version/member IDs follow the current primary file. Save to expose additional blank rows, up to100 members,64 MiB each and256 MiB in total. Controlled package delivery supports a private ZIP or an individual member; every selected file must independently permit access.', 'vaultweave' ) . '</p>';
		$count = min( 100, count( $rows ) + 5 );
		for ( $index = 0; $index < $count; ++$index ) {
			$row = $rows[ $index ] ?? array(
				'id'      => '',
				'file'    => '',
				'version' => '',
				'member'  => '',
				'name'    => '',
				'title'   => '',
			);
			echo '<fieldset class="vwv-panel"><legend>' . esc_html( sprintf( /* translators: %d: one-based package row number. */ __( 'Member %d', 'vaultweave' ), $index + 1 ) ) . '</legend><input type="hidden" name="vwv_rows[' . esc_attr( $index ) . '][id]" value="' . esc_attr( $row['id'] ) . '">';
			self::vwv_field( 'vwv_rows[' . $index . '][order]', __( 'Order', 'vaultweave' ), (string) ( $index + 1 ), 'number' );
			foreach ( array(
				'file'    => __( 'Protected file ID', 'vaultweave' ),
				'title'   => __( 'Member title', 'vaultweave' ),
				'name'    => __( 'Name inside ZIP', 'vaultweave' ),
				'version' => __( 'Retained version ID (optional)', 'vaultweave' ),
				'member'  => __( 'Retained member ID (optional)', 'vaultweave' ),
			) as $key => $label ) {
				self::vwv_field( 'vwv_rows[' . $index . '][' . $key . ']', $label, (string) $row[ $key ] );
			}
			if ( '' !== $row['file'] ) {
				echo '<a href="' . esc_url(
					add_query_arg(
						array(
							'page'   => 'vwv-files',
							'vwv_id' => $row['file'],
						),
						admin_url( 'admin.php' )
					)
				) . '">' . esc_html__( 'Edit this file and its access rules', 'vaultweave' ) . '</a>';
			}
			echo '</fieldset>';
		}
		echo '<button class="vwv-button" type="submit">' . esc_html( $existing ? __( 'Save package members', 'vaultweave' ) : __( 'Create private package', 'vaultweave' ) ) . '</button></form>';
		if ( $existing ) {
			echo '<form class="vwv-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="vwv_package"><input type="hidden" name="vwv_operation" value="detach"><input type="hidden" name="vwv_id" value="' . esc_attr( $file ) . '"><input type="hidden" name="vwv_revision" value="' . esc_attr( $revision ) . '">';
			wp_nonce_field( 'vwv_package_detach_' . $file . '_' . $revision, 'vwv_package_nonce_detach' );
			echo '<p>' . esc_html__( 'Detach the package definition while preserving all files, versions and access rules. Private cached archives remain for safe cleanup.', 'vaultweave' ) . '</p><button class="vwv-button vwv-button-secondary" type="submit">' . esc_html__( 'Detach package', 'vaultweave' ) . '</button></form>';
		}
		echo '</section>';
	}

	/**
	 * Parses bounded native POST rows without accepting authority attributes.
	 *
	 * @since 1.0.0
	 * @param array $rows Already-unslashed native form rows.
	 * @return array|WP_Error Typed ordered members or invalid input.
	 */
	private static function vwv_post_rows( array $rows ) {
		if ( ! array_is_list( $rows ) || count( $rows ) > 100 ) {
			return self::vwv_error( 'rows' );
		}
		$result = array();
		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) || array_keys( $row ) !== array( 'id', 'order', 'file', 'title', 'name', 'version', 'member' ) ) {
				return self::vwv_error( 'row' );
			}
			foreach ( $row as $value ) {
				if ( ! is_string( $value ) || strlen( $value ) > 512 ) {
					return self::vwv_error( 'row' );
				}
			}
			if ( '' === $row['file'] ) {
				continue;
			}
			if ( ! preg_match( '/^[1-9][0-9]{0,9}$/D', $row['file'] ) ) {
				return self::vwv_error( 'id' );
			}
			if ( ! preg_match( '/^(?:[1-9][0-9]?|100)$/D', $row['order'] ) || isset( $result[ (int) $row['order'] ] ) ) {
				return self::vwv_error( 'order' );
			}
			$order = (int) $row['order'];
			unset( $row['order'] );
			$row['file']      = (int) $row['file'];
			$result[ $order ] = $row;
		}
		ksort( $result, SORT_NUMERIC );
		return array_values( $result );
	}

	/**
	 * Handles only authenticated native package forms with exact object nonces.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_handle() {
		$operation = isset( $_POST['vwv_operation'] ) && is_string( $_POST['vwv_operation'] ) ? sanitize_key( wp_unslash( $_POST['vwv_operation'] ) ) : '';
		$raw_id    = isset( $_POST['vwv_id'] ) && is_string( $_POST['vwv_id'] ) ? sanitize_text_field( wp_unslash( $_POST['vwv_id'] ) ) : '';
		$id        = preg_match( '/^[1-9][0-9]{0,9}$/D', $raw_id ) ? (int) $raw_id : 0;
		$revision  = isset( $_POST['vwv_revision'] ) && is_string( $_POST['vwv_revision'] ) ? sanitize_text_field( wp_unslash( $_POST['vwv_revision'] ) ) : '';
		$nonce_key = 'vwv_package_nonce_' . $operation;
		$nonce     = isset( $_POST[ $nonce_key ] ) && is_string( $_POST[ $nonce_key ] ) ? sanitize_text_field( wp_unslash( $_POST[ $nonce_key ] ) ) : '';
		$identity  = self::vwv_actor();
		$record    = $id > 0 ? VWV_Store::vwv_record( $id ) : self::vwv_error( 'id' );
		if ( ! in_array( $operation, array( 'create', 'save', 'detach' ), true ) || is_wp_error( $identity ) || is_wp_error( $record ) || ! self::vwv_manage( $record, $identity ) || ! wp_verify_nonce( $nonce, 'vwv_package_' . $operation . '_' . $id . '_' . $revision ) ) {
			wp_die( esc_html__( 'The package request is not authorized.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$rows = isset( $_POST['vwv_rows'] ) && is_array( $_POST['vwv_rows'] ) ? self::vwv_post_rows( map_deep( wp_unslash( $_POST['vwv_rows'] ), 'sanitize_text_field' ) ) : self::vwv_error( 'rows' );
		if ( 'detach' === $operation ) {
			$result = self::vwv_save( $id, array(), $revision );
		} elseif ( is_wp_error( $rows ) || ! $rows ) {
			$result = self::vwv_error( 'rows' );
		} elseif ( 'create' === $operation ) {
			$title       = isset( $_POST['vwv_title'] ) && is_string( $_POST['vwv_title'] ) ? sanitize_text_field( wp_unslash( $_POST['vwv_title'] ) ) : '';
			$description = isset( $_POST['vwv_description'] ) && is_string( $_POST['vwv_description'] ) ? sanitize_textarea_field( wp_unslash( $_POST['vwv_description'] ) ) : '';
			$result      = self::vwv_create( $rows, $title, $description );
		} else {
			$result = self::vwv_save( $id, $rows, $revision );
		}
		set_transient(
			'vwv_feedback_' . $identity[0],
			array(
				'type'    => is_wp_error( $result ) ? 'error' : 'success',
				'message' => is_wp_error( $result ) ? $result->get_error_message() : __( 'The package was saved. Source files and access rules were preserved.', 'vaultweave' ),
			),
			120
		);
		$target = is_int( $result ) && $result > 0 ? $result : $id;
		wp_safe_redirect(
			add_query_arg(
				array(
					'page'   => 'vwv-files',
					'vwv_id' => $target,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Returns bounded visible package choices without byte authority or secrets.
	 *
	 * @since 1.0.0
	 * @param int $package Exact current package ID.
	 * @return array|WP_Error Current display metadata or a safe unavailable result.
	 */
	public static function vwv_download_manifest( $package ) {
		if ( ! is_int( $package ) || $package < 1 || ! is_callable( array( 'VWV_Access_UI', 'vwv_open_nonce' ) ) ) {
			return self::vwv_error( 'display' );
		}
		$session    = wp_get_session_token();
		$actor      = get_current_user_id();
		$record     = VWV_Store::vwv_record( $package );
		$definition = is_wp_error( $record ) ? null : ( $record['integration']['package'] ?? null );
		if ( ! is_array( $definition ) || is_wp_error( VWV_Packages::vwv_validate( $definition ) ) || 'protected' !== $record['status'] ) {
			return self::vwv_error( 'display' );
		}
		$files = array( $package );
		foreach ( $definition['members'] as $member ) {
			$files[] = $member['file'];
		}
		$prepared = is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ? VWV_Commerce_Runtime::vwv_prepare_consumer( array_values( array_unique( $files, SORT_REGULAR ) ) ) : new WP_Error( 'vwv_purchase_unavailable', __( 'Current paid access preparation is unavailable.', 'vaultweave' ) );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		$display = VWV_Policy::vwv_public_record( $package, $actor );
		if ( is_wp_error( $display ) || get_current_user_id() !== $actor || wp_get_session_token() !== $session || VWV_Store::vwv_record( $package ) !== $record ) {
			return self::vwv_error( 'display' );
		}
		$package_row = self::vwv_download_subject( $package, $display );
		if ( is_wp_error( $package_row ) ) {
			return $package_row;
		}
		$rows = array();
		$all  = true;
		foreach ( $definition['members'] as $member ) {
			$child    = VWV_Policy::vwv_public_record( $member['file'], $actor );
			$settings = is_wp_error( $child ) ? $child : VWV_File_Services::vwv_settings( $member['file'] );
			if ( is_wp_error( $settings ) || $settings['view_only'] ) {
				$all = false;
				continue;
			}
			$row = self::vwv_download_subject( $member['file'], $child );
			if ( is_wp_error( $row ) ) {
				return $row;
			}
			$row['entry'] = $member['id'];
			$rows[]       = $row;
		}
		if ( get_current_user_id() !== $actor || wp_get_session_token() !== $session || ( $actor && '' === $session ) || VWV_Store::vwv_record( $package ) !== $record || true !== VWV_Policy::vwv_visible( $package, $actor ) ) {
			return self::vwv_error( 'display_changed' );
		}
		$titles = array_column( $definition['members'], 'title', 'id' );
		foreach ( $rows as $index => $row ) {
			$current  = VWV_Policy::vwv_public_record( $row['file'], $actor );
			$settings = VWV_File_Services::vwv_settings( $row['file'] );
			if ( is_wp_error( $current ) || is_wp_error( $settings ) || $settings['view_only'] || $current['title'] !== $row['title'] || get_current_user_id() !== $actor || wp_get_session_token() !== $session ) {
				return self::vwv_error( 'display_changed' );
			}
			$title                   = $titles[ $row['entry'] ];
			$rows[ $index ]['title'] = preg_match( '/\P{Z}/u', $title ) ? $title : $row['title'];
		}
		$manifest = array(
			'schema'   => 1,
			'id'       => $package,
			'revision' => $definition['revision'],
			'parent'   => $package_row,
			'members'  => $rows,
			'full'     => $all,
			'url'      => wp_make_link_relative( VWV_Delivery::vwv_url( $package ) ),
			'access'   => wp_make_link_relative( admin_url( 'admin-post.php' ) ),
		);
		$hint     = self::vwv_download_verification_hint( $manifest, $actor, $session );
		if ( null !== $hint ) {
			$manifest['downloadVerification'] = $hint;
		}
		$json = wp_json_encode( $manifest );
		return ! is_string( $json ) || strlen( $json ) > 131072 ? self::vwv_error( 'display_size' ) : $manifest;
	}

	/**
	 * Minimizes a currently visible file for the existing access controller.
	 *
	 * @since 1.0.0
	 * @param int   $file Exact visible file.
	 * @param array $display Actual current Policy public DTO.
	 * @return array|WP_Error Nonsecret labels, scope names and opening nonce.
	 */
	private static function vwv_download_subject( $file, array $display ) {
		$scopes = VWV_Policy::vwv_password_scopes( $file );
		$nonce  = VWV_Access_UI::vwv_open_nonce( $file );
		if ( is_wp_error( $scopes ) || is_wp_error( $nonce ) || ! is_string( $display['title'] ?? null ) || true !== VWV_Policy::vwv_visible( $file, get_current_user_id() ) ) {
			return self::vwv_error( 'display_scope' );
		}
		return array(
			'file'   => $file,
			'title'  => $display['title'],
			'scopes' => $scopes,
			'nonce'  => $nonce,
		);
	}

	/**
	 * Enqueues assets only for a rendered customer package component.
	 *
	 * @since 1.0.0
	 */
	private static function vwv_download_assets() {
		wp_enqueue_style( 'vwv-packages', VWV_URL . 'assets/css/packages.css', array(), VWV_VERSION );
		wp_enqueue_script( 'vwv-packages', VWV_URL . 'assets/js/packages.js', array(), VWV_VERSION, true );
		wp_localize_script(
			'vwv-packages',
			'vwvPackages',
			array(
				'ready'               => __( 'Choose files, complete each access check and save your download.', 'vaultweave' ),
				'failed'              => __( 'The download or access check could not complete. Refresh current access before retrying.', 'vaultweave' ),
				'unsupported'         => __( 'This browser can save at most 64 MiB without native file streaming. Choose a smaller authorized selection or use a browser with native file saving.', 'vaultweave' ),
				'working'             => __( 'Working. Canceling a save does not guarantee that transmitted download usage is refunded.', 'vaultweave' ),
				'saved'               => __( 'Download saved.', 'vaultweave' ),
				'buffered'            => __( 'Download received. Use Save downloaded file to save it; disk storage is not yet confirmed.', 'vaultweave' ),
				'canceled'            => __( 'Canceled. Server-observed download usage may still apply.', 'vaultweave' ),
				'link'                => __( 'Private link ID (optional)', 'vaultweave' ),
				'token'               => __( 'Private token (optional)', 'vaultweave' ),
				'password'            => __( 'Password for', 'vaultweave' ),
				'checks'              => __( 'Open or refresh access checks', 'vaultweave' ),
				'parent'              => __( 'Parent package access', 'vaultweave' ),
				'file'                => __( 'File access', 'vaultweave' ),
				'downloadVerify'      => __( 'Verify this download', 'vaultweave' ),
				'downloadVerified'    => __( 'Verification complete. Select the same download button to save the file.', 'vaultweave' ),
				'downloadUnsupported' => __( 'Verified ZIP downloads require a browser that supports native file saving.', 'vaultweave' ),
			)
		);
	}

	/**
	 * Renders selection and private credential entry using existing delivery.
	 *
	 * @since 1.0.0
	 * @param int $package Exact current package ID.
	 * @return string Escaped private component or a generic unavailable state.
	 */
	public static function vwv_render_downloads( $package ) {
		$manifest = self::vwv_download_manifest( $package );
		if ( is_wp_error( $manifest ) || ! $manifest['members'] ) {
			return '<p class="vwv-package-ui">' . esc_html__( 'This package is unavailable. Refresh its current access requirements.', 'vaultweave' ) . '</p>';
		}
		$actor    = get_current_user_id();
		$session  = wp_get_session_token();
		$template = is_callable( array( 'VWV_Template_Runtime', 'vwv_render' ) ) ? VWV_Template_Runtime::vwv_render(
			'package',
			$package,
			$actor,
			static function () {
				return array( 'action' => 'package' );
			}
		) : new WP_Error( 'vwv_template_unavailable', __( 'The package template is unavailable.', 'vaultweave' ) );
		if ( is_wp_error( $template ) || ! is_string( $template ) || get_current_user_id() !== $actor || wp_get_session_token() !== $session ) {
			return '<p class="vwv-package-ui">' . esc_html__( 'The package template is unavailable. Refresh its current access requirements.', 'vaultweave' ) . '</p>';
		}
		wp_enqueue_style( 'vwv-templates', VWV_URL . 'assets/css/templates.css', array(), VWV_VERSION );
		self::vwv_download_assets();
		if ( ! headers_sent() ) {
			nocache_headers();
			header( 'Cache-Control: private, no-store, max-age=0' );
			header( 'Referrer-Policy: no-referrer' );
		}
		$id   = wp_unique_id( 'vwv-package-' );
		$html = '<section class="vwv-package-ui" id="' . esc_attr( $id ) . '" data-vwv-package="' . esc_attr( wp_json_encode( $manifest ) ) . '">' . $template . '<h3>' . esc_html__( 'Download package files', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Every selected file keeps its own access checks and limits. Native file streaming supports ZIPs up to 257 MiB; other supported browsers buffer at most 64 MiB. JavaScript and HTTPS are required for private credentials. Entered credentials remain only on this page until cancellation or the download finishes.', 'vaultweave' ) . '</p><fieldset><legend>' . esc_html__( 'Files to download', 'vaultweave' ) . '</legend>';
		foreach ( $manifest['members'] as $index => $member ) {
			$field = $id . '-entry-' . $index;
			$html .= '<div class="vwv-package-member"><label for="' . esc_attr( $field ) . '"><input type="checkbox" id="' . esc_attr( $field ) . '" name="vwv_package_entry" value="' . esc_attr( $member['entry'] ) . '" checked> ' . esc_html( $member['title'] ) . '</label><button type="button" data-vwv-package-raw="' . esc_attr( $member['entry'] ) . '" disabled>' . esc_html__( 'Download this file', 'vaultweave' ) . '</button></div>';
		}
		$html .= '</fieldset>';
		if ( ! $manifest['full'] ) {
			$html .= '<p>' . esc_html__( 'The complete package is unavailable. You may explicitly choose currently visible files.', 'vaultweave' ) . '</p>';
		}
		$buttons    = new WP_HTML_Tag_Processor( $template );
		$has_button = false;
		while ( $buttons->next_tag( 'BUTTON' ) ) {
			if ( null !== $buttons->get_attribute( 'data-vwv-package-all' ) ) {
				$has_button = true;
				break;
			}
		}
		$fallback = $has_button ? '' : '<button type="button" data-vwv-package-all disabled>' . esc_html__( 'Download all as ZIP', 'vaultweave' ) . '</button>';
		return $html . '<div data-vwv-package-credentials></div><div class="vwv-package-actions">' . $fallback . '<button type="button" data-vwv-package-selected disabled>' . esc_html__( 'Download selected as ZIP', 'vaultweave' ) . '</button><button type="button" data-vwv-package-cancel disabled>' . esc_html__( 'Cancel and clear credentials', 'vaultweave' ) . '</button><a data-vwv-package-save hidden download rel="noreferrer">' . esc_html__( 'Save downloaded file', 'vaultweave' ) . '</a></div><output role="status" tabindex="-1" aria-live="polite" data-vwv-package-status>' . esc_html__( 'Enable JavaScript on HTTPS to use private package downloads.', 'vaultweave' ) . '</output></section>';
	}

	/**
	 * Defines exact package and reused gate markup for native KSES consumers.
	 *
	 * @since 1.0.0
	 * @return array Safe tag and attribute map, without script or event handlers.
	 */
	public static function vwv_allowed_html() {
		$allowed = VWV_Access_UI::vwv_allowed_html();
		if ( is_callable( array( 'VWV_Templates', 'vwv_allowed_html' ) ) ) {
			foreach ( VWV_Templates::vwv_allowed_html() as $tag => $attributes ) {
				$allowed[ $tag ] = array_merge( $allowed[ $tag ] ?? array(), $attributes );
			}
		}
		$extra = array(
			'section' => array( 'data-vwv-package' ),
			'div'     => array( 'data-vwv-package-credentials' ),
			'button'  => array( 'data-vwv-package-raw', 'data-vwv-package-all', 'data-vwv-package-selected', 'data-vwv-package-cancel', 'disabled' ),
			'a'       => array( 'data-vwv-package-save', 'hidden', 'download', 'rel' ),
			'output'  => array( 'role', 'tabindex', 'aria-live', 'data-vwv-package-status' ),
		);
		foreach ( $extra as $tag => $attributes ) {
			foreach ( $attributes as $attribute ) {
				$allowed[ $tag ][ $attribute ] = true;
			}
		}
		return $allowed;
	}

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
	 * Captures native request facts only outside a retryable candidate.
	 *
	 * @since 1.0.0
	 * @param int $package Actual held package.
	 * @return array Native identity observations, never a permission proof.
	 */
	private static function vwv_bot_native( int $package ): array {
		$user = wp_get_current_user();
		return array(
			'user'        => $user,
			'actor'       => get_current_user_id(),
			'session'     => wp_get_session_token(),
			'data_object' => $user instanceof WP_User && is_object( $user->data ) ? $user->data : null,
			'data'        => $user instanceof WP_User && is_object( $user->data ) ? get_object_vars( $user->data ) : null,
			'roles'       => $user instanceof WP_User ? $user->roles : null,
			'cookies'     => self::vwv_bot_cookies( $package ),
		);
	}

	/**
	 * Projects only the actual original held frame's immutable native values.
	 *
	 * @since 1.0.0
	 * @param array $scope Actual private frame.
	 * @return array|WP_Error Exact original values or safe denial.
	 */
	private static function vwv_bot_projection( array $scope ): array|WP_Error {
		$projection = array();
		foreach ( array( 'package', 'actor', 'native', 'recipient', 'session', 'selection', 'definition', 'contexts' ) as $key ) {
			if ( ! array_key_exists( $key, $scope ) || null !== ReflectionReference::fromArrayElement( $scope, $key ) ) {
				return self::vwv_bot_error( 'frame' );
			}
			$projection[ $key ] = $scope[ $key ];
		}
		if ( ! is_int( $projection['package'] ) || $projection['package'] < 1 || ! is_int( $projection['actor'] ) || $projection['actor'] < 0 || ! is_string( $projection['session'] ) || ! is_array( $projection['recipient'] ) || ! is_array( $projection['selection'] ) || ! is_array( $projection['definition'] ) || ! is_array( $projection['definition']['members'] ?? null ) || ! is_array( $projection['contexts'] ) ) {
			return self::vwv_bot_error( 'frame' );
		}
		return self::vwv_bot_tree( $projection ) ? $projection : self::vwv_bot_error( 'frame' );
	}

	/**
	 * Observes the genuine currently held package frame after native validation.
	 *
	 * Preparation never creates a frame or replaces an earlier observation.
	 * Existing package/member permission and byte checks remain mandatory.
	 *
	 * @since 1.0.0
	 * @param int   $package Actual current package ID.
	 * @param int   $actor Actual current native account, or genuine guest zero.
	 * @param array $selection Empty for all, or the exact held native entry subset.
	 * @return object|WP_Error Actual frame identity, never an array-shaped authority.
	 */
	public static function vwv_bot_scope( int $package, int $actor, array $selection ): object {
		$opening = self::vwv_bot_native( $package );
		$scope   = self::$vwv_scope;
		if ( $package < 1 || $actor < 0 || ! is_array( $scope ) || ! ( $scope['bot_frame'] ?? null ) instanceof stdClass || ( $scope['package'] ?? null ) !== $package || ( $scope['actor'] ?? null ) !== $actor || $opening['actor'] !== $actor || ! $opening['user'] instanceof WP_User || ! is_object( $opening['data_object'] ) || ! is_array( $opening['data'] ) || ! is_array( $opening['roles'] ) || $opening['cookies'] instanceof WP_Error || ! self::vwv_bot_tree( array( $selection, $opening['data'], $opening['roles'] ) ) || ! array_is_list( $selection ) || count( $selection ) > 100 || count( $selection ) !== count( array_unique( $selection, SORT_REGULAR ) ) ) {
			return self::vwv_bot_error( 'frame' );
		}
		foreach ( $selection as $entry ) {
			if ( ! is_string( $entry ) || ! preg_match( '/^[a-f0-9]{24}$/D', $entry ) ) {
				return self::vwv_bot_error( 'selection' );
			}
		}
		$projection = self::vwv_bot_projection( $scope );
		if ( $projection instanceof WP_Error || self::vwv_session( $package, $actor ) !== $scope['session'] ) {
			return self::vwv_bot_error( 'frame' );
		}
		$selected = array();
		$files    = array( $package );
		foreach ( $scope['definition']['members'] as $entry ) {
			if ( ! $selection || in_array( $entry['id'], $selection, true ) ) {
				$selected[] = $entry['id'];
				$files[]    = $entry['file'];
			}
		}
		$files = array_values( array_unique( $files ) );
		sort( $files, SORT_NUMERIC );
		if ( $selected !== $scope['selection'] || ( $selection && count( $selection ) !== count( $selected ) ) ) {
			return self::vwv_bot_error( 'selection' );
		}
		foreach ( $files as $file ) {
			if ( self::vwv_context( $package, $file, $actor ) instanceof WP_Error ) {
				return self::vwv_bot_error( 'context' );
			}
		}
		$state = VWV_Admission::vwv_read();
		$pins  = $state instanceof WP_Error ? $state : self::vwv_bot_pins( $state );
		if ( $pins instanceof WP_Error ) {
			return self::vwv_bot_error( 'state' );
		}
		$expires = time() + 60;
		foreach ( $files as $file ) {
			if ( true !== VWV_Policy::vwv_check_state( $state, $file, $actor, $scope['contexts'][ $file ] ) ) {
				return self::vwv_bot_error( 'context' );
			}
			$grant_id = $scope['contexts'][ $file ]['claims']['grant_id'];
			$deadline = '' !== $grant_id ? ( $state['grants'][ $grant_id ]['expires'] ?? 0 ) : 0;
			if ( $deadline > 0 ) {
				$expires = min( $expires, $deadline );
			}
		}
		if ( 0 === $actor ) {
			$cookie = $opening['cookies'][ 'vwv_package_' . $package ][1] ?? '';
			if ( ! is_string( $cookie ) || ! preg_match( '/^[a-f0-9]{64}\.([0-9]{1,12})\.[a-f0-9]{64}$/D', $cookie, $parts ) ) {
				return self::vwv_bot_error( 'guest' );
			}
			$expires = min( $expires, (int) $parts[1] );
		}
		if ( self::vwv_bot_native( $package ) !== $opening || ! is_array( self::$vwv_scope ) || self::$vwv_scope['bot_frame'] !== $scope['bot_frame'] || self::vwv_bot_projection( self::$vwv_scope ) !== $projection || $expires <= time() ) {
			return self::vwv_bot_error( 'changed' );
		}
		if ( isset( self::$vwv_scope['bot_observation'] ) ) {
			return self::vwv_bot_candidate( $state, $scope['bot_frame'] ) instanceof WP_Error ? self::vwv_bot_error( 'changed' ) : $scope['bot_frame'];
		}
		$dto                                = array(
			'package'    => $package,
			'actor'      => $actor,
			'session'    => $scope['session'],
			'selection'  => $scope['selection'],
			'definition' => $scope['definition'],
			'contexts'   => $scope['contexts'],
			'files'      => $files,
			'guest'      => 0 === $actor ? $scope['native'] : '',
			'expires'    => $expires,
		);
		self::$vwv_scope['bot_observation'] = array(
			'object'     => $scope['bot_frame'],
			'projection' => $projection,
			'native'     => $opening,
			'pins'       => $pins,
			'dto'        => $dto,
		);
		return $scope['bot_frame'];
	}

	/**
	 * Compares a genuine still-held frame using supplied current candidate state.
	 *
	 * No native getter, context resolver, hook, persistence or callback runs here.
	 * A returned binding never grants permission or authenticates source bytes.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual current Admission candidate.
	 * @param object $frame Genuine frame object returned during this held lifetime.
	 * @return array|WP_Error Internal immutable package binding or denial.
	 */
	public static function vwv_bot_candidate( array $state, object $frame ): array|WP_Error {
		$scope = self::$vwv_scope;
		$row   = is_array( $scope ) ? ( $scope['bot_observation'] ?? null ) : null;
		if ( ! is_array( $row ) || ( $scope['bot_frame'] ?? null ) !== $frame || $row['object'] !== $frame || time() >= $row['dto']['expires'] || self::vwv_bot_projection( $scope ) !== $row['projection'] || self::vwv_bot_pins( $state ) !== $row['pins'] ) {
			return self::vwv_bot_error( 'changed' );
		}
		$native = $row['native'];
		$user   = $GLOBALS['current_user'] ?? null;
		if ( $user !== $native['user'] || $user->ID !== $native['actor'] || $user->data !== $native['data_object'] || ! is_object( $user->data ) || get_object_vars( $user->data ) !== $native['data'] || $user->roles !== $native['roles'] || self::vwv_bot_cookies( $row['dto']['package'] ) !== $native['cookies'] ) {
			return self::vwv_bot_error( 'changed' );
		}
		return $row['dto'];
	}

	/**
	 * Exposes only the current ZIP verification presentation for visible entries.
	 *
	 * The download controller independently revalidates the exact request.
	 *
	 * @since 1.0.0
	 * @param array  $manifest Visible native package manifest.
	 * @param int    $actor Current native reader.
	 * @param string $session Current native session token.
	 * @return array|false|null Hint, unavailable, or the default picker.
	 */
	private static function vwv_download_verification_hint( array $manifest, int $actor, string $session ): array|false|null {
		$state = VWV_Admission::vwv_read();
		$files = array_values( array_unique( array_column( $manifest['members'], 'file' ), SORT_REGULAR ) );
		$scope = is_wp_error( $state ) ? $state : VWV_Gate_Configuration::vwv_selection( $state, $manifest['id'], $files );
		if ( 'none' === $scope ) {
			return null;
		}
		if ( is_wp_error( $scope ) || ! is_callable( array( 'VWV_Gate_Runtime', 'vwv_native_ready' ) ) || ! VWV_Gate_Runtime::vwv_native_ready( 'download' ) || ! is_ssl() || 1 > $actor || '' === $session || get_current_user_id() !== $actor || wp_get_session_token() !== $session ) {
			return false;
		}

		$parent = VWV_Gate_Configuration::vwv_selection( $state, $manifest['id'] );
		if ( is_wp_error( $parent ) ) {
			return false;
		}
		$entries = array();
		if ( 'none' === $parent ) {
			$picked = array();
			foreach ( $files as $file ) {
				$member = VWV_Gate_Configuration::vwv_selection( $state, $file );
				if ( is_wp_error( $member ) ) {
					return false;
				}
				$picked[ $file ] = 'none' !== $member;
			}
			foreach ( $manifest['members'] as $row ) {
				if ( $picked[ $row['file'] ] ) {
					$entries[] = $row['entry'];
				}
			}
		}
		return array(
			'post'    => admin_url( 'admin-post.php', 'https' ),
			'nonce'   => wp_create_nonce( 'vwv_download_package_intent:' . $manifest['id'] . ':' . $manifest['revision'] ),
			'parent'  => 'none' !== $parent,
			'entries' => $entries,
		);
	}
}
