<?php
/**
 * Private grant lifecycle and bounded controlled HTTP delivery.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Delivers only bytes admitted under current protection and access rules.
 *
 * @since 1.0.0
 */
final class VWV_Delivery {

	/**
	 * Exact synchronous private POST values; absent for ordinary query routes.
	 *
	 * @var array|null
	 */
	private static $vwv_private_entry = null;

	/**
	 * Builds a stable controlled route without issuing a credential.
	 *
	 * @since 1.0.0
	 * @param int   $id File ID.
	 * @param array $args Optional member/version/grant values.
	 * @return string
	 */
	public static function vwv_url( $id, array $args = array() ) {
		$query = array( 'vwv_download' => absint( $id ) );
		foreach ( array( 'member', 'version', 'grant', 'token', 'inline', 'entry', 'entries' ) as $key ) {
			if ( isset( $args[ $key ] ) && is_scalar( $args[ $key ] ) ) {
				$query[ 'vwv_' . $key ] = (string) $args[ $key ];
			}
		}
		return add_query_arg( $query, home_url( '/' ) );
	}

	/**
	 * Issues one explicit private grant and returns its secret URL once.
	 *
	 * @since 1.0.0
	 * @param int   $id File ID.
	 * @param array $constraints Typed recipient/mode/expiry/use constraints.
	 * @return array|WP_Error
	 */
	public static function vwv_issue( $id, array $constraints ) {
		return self::vwv_issue_execute( $id, $constraints );
	}

	/**
	 * Issues one operation-bound approved link while preserving every policy.
	 *
	 * @since 1.0.0
	 * @param int    $id Exact current file.
	 * @param array  $constraints Exact server-persisted request constraints.
	 * @param string $proof One-use current manager authorization.
	 * @return array|WP_Error Actual native grant and immediate controlled URL.
	 */
	public static function vwv_issue_operation( $id, array $constraints, $proof ) {
		if ( ! is_callable( array( 'VWV_Access_Runtime', 'vwv_issue_context' ) ) ) {
			return new WP_Error( 'vwv_access_issue_service', __( 'The trusted private request issuance service is unavailable.', 'vaultweave' ) );
		}
		$operation = VWV_Access_Runtime::vwv_issue_context( $proof, $id );
		if ( is_wp_error( $operation ) || ( $operation['receipt']['constraints'] ?? null ) !== $constraints ) {
			return is_wp_error( $operation ) ? $operation : new WP_Error( 'vwv_access_issue_constraints', __( 'The private request constraints changed.', 'vaultweave' ) );
		}
		return self::vwv_issue_execute( $id, $constraints, $operation );
	}

	/**
	 * Shares native grant issuance and its existing accounting boundary.
	 *
	 * @since 1.0.0
	 * @param int   $id File ID.
	 * @param array $constraints Typed recipient and delivery constraints.
	 * @param array $operation Optional validated approved request.
	 * @param array $form_operation Optional genuine Forms issue proof.
	 * @param array $payment_operation Optional genuine payment fulfillment handle.
	 * @return array|WP_Error Actual native link result.
	 */
	private static function vwv_issue_execute( $id, array $constraints, array $operation = array(), array $form_operation = array(), array $payment_operation = array() ) {
		$payment_live = null;
		if ( $payment_operation ) {
			if ( $operation || $form_operation || 1 !== count( $payment_operation ) || ! is_string( $payment_operation['handle'] ?? null ) ) {
				return self::vwv_payment_error( 'operation' );
			}
			$payment_state = VWV_Admission::vwv_read();
			$payment_live  = is_wp_error( $payment_state ) ? $payment_state : self::vwv_payment_current( $payment_state, (int) $id, $payment_operation['handle'], 'grant', true );
			if ( is_wp_error( $payment_live ) || self::vwv_payment_constraints( $payment_live['receipt'] ) !== $constraints ) {
				return is_wp_error( $payment_live ) ? $payment_live : self::vwv_payment_error( 'constraints' );
			}
		}
		$form_live = null;
		if ( $form_operation ) {
			if ( $operation || count( $form_operation ) !== 1 || ! self::vwv_form_hex( $form_operation['proof'] ?? null, 64 ) ) {
				return self::vwv_form_error( 'proof' );
			}
			$form_state = VWV_Admission::vwv_read();
			$form_live  = is_wp_error( $form_state ) ? $form_state : self::vwv_form_issue_current( $form_state, $id, $constraints, $form_operation['proof'] );
			if ( is_wp_error( $form_live ) ) {
				return $form_live;
			}
		}
		$record = VWV_Store::vwv_record( $id );
		$actor  = get_current_user_id();
		if ( is_wp_error( $record ) || ( ! $form_operation && ! $payment_operation && ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || $record['owner'] !== $actor ) ) ) {
			return new WP_Error( 'vwv_forbidden', __( 'You cannot issue a private link for this file.', 'vaultweave' ) );
		}
		$package = self::vwv_package_record( (int) $id, $record );
		if ( is_wp_error( $package ) ) {
			return $package;
		}
		$session = '';
		if ( false === $package ) {
			$member = VWV_File_Runtime::vwv_identity( (int) $id );
			if ( is_wp_error( $member ) ) {
				return $member;
			}
		} elseif ( ! $payment_operation ) {
			if ( $operation || $form_operation ) {
				return self::vwv_package_error( 'operation_receipt' );
			}
			$native = wp_get_session_token();
			if ( $actor < 1 || ! is_string( $native ) || '' === $native ) {
				return self::vwv_package_error( 'issuer_session' );
			}
			$session = hash_hmac( 'sha256', $native, wp_salt( 'nonce' ) );
		}
		$mode              = $constraints['mode'] ?? 'recipient';
		$user              = $constraints['user'] ?? $actor;
		$expires           = $constraints['expires'] ?? time() + DAY_IN_SECONDS;
		$starts            = $constraints['starts'] ?? 0;
		$max_uses          = $constraints['max_uses'] ?? 0;
		$payment_unlimited = $payment_operation && 0 === $expires && 0 === $payment_live['receipt']['offer']['expires_after'];
		if ( ! in_array( $mode, array( 'recipient', 'bearer' ), true ) || ! is_int( $user ) || $user < 0 || ! is_int( $expires ) || ( ! $payment_unlimited && $expires <= time() ) || ! is_int( $starts ) || $starts < 0 || ( ! $payment_unlimited && $starts >= $expires ) || ! is_int( $max_uses ) || $max_uses < 0 || ( 'recipient' === $mode && ! get_userdata( $user ) ) ) {
			return new WP_Error( 'vwv_link_constraints', __( 'Choose a valid recipient, expiry and use allowance.', 'vaultweave' ) );
		}
		if ( false !== $package && ! $payment_operation ) {
			$state   = VWV_Admission::vwv_read();
			$allowed = is_wp_error( $state ) ? $state : self::vwv_package_issuer( (int) $id, $actor, $session, $package, $state, $mode );
			if ( is_wp_error( $allowed ) ) {
				return $allowed;
			}
		}
		$link_id = wp_insert_post(
			array_merge(
				array(
					'post_type'   => 'vwv_link',
					'post_status' => 'private',
					'post_author' => $actor,
					'post_title'  => $record['title'],
				),
				$form_operation ? array( 'post_name' => 'vwv-form-' . self::vwv_form_operation( $form_live['receipt'], $id ) ) : ( $payment_operation ? array( 'post_name' => 'vwv-paypal-' . $payment_live['operation'] ) : array() )
			),
			true
		);
		if ( is_wp_error( $link_id ) ) {
			return $link_id;
		}
		$token = bin2hex( random_bytes( 32 ) );
		$grant = array(
			'file'         => (int) $id,
			'user'         => $form_operation ? $user : ( 'recipient' === $mode ? $user : 0 ),
			'mode'         => $mode,
			'revoked'      => (bool) $form_operation,
			'expires'      => $expires,
			'starts'       => $starts,
			'max_uses'     => $max_uses,
			'password_id'  => '',
			'token_digest' => hash( 'sha256', $token ),
			'created'      => time(),
		);
		if ( $operation ) {
			$secret = VWV_Access_Runtime::vwv_seal_token( $token, $operation['context'], $link_id );
			if ( is_wp_error( $secret ) ) {
				return $secret;
			}
			$grant['access'] = array(
				'request'     => $operation['context']['request'],
				'operation'   => $operation['context']['operation'],
				'challenge'   => $operation['context']['challenge'],
				'fingerprint' => $operation['receipt']['fingerprint'],
				'secret'      => $secret,
			);
		}
		if ( $form_operation ) {
			$row     = $form_live['receipt'];
			$binding = array(
				'receipt'   => $row['id'],
				'effect'    => $row['effect']['id'],
				'revision'  => $row['revision'],
				'operation' => self::vwv_form_operation( $row, $id ),
				'grant'     => (int) $link_id,
			);
			foreach ( array( 'file', 'user', 'mode', 'starts', 'expires', 'max_uses', 'password_id', 'token_digest' ) as $key ) {
				$binding[ $key ] = $grant[ $key ];
			}
			$secret = VWV_Forms_Runtime::vwv_seal_token( $token, $binding );
			if ( is_wp_error( $secret ) ) {
				return $secret;
			}
			$active            = $grant;
			$active['revoked'] = false;
			$stable            = array_intersect_key( $active, array_flip( array( 'file', 'user', 'mode', 'token_digest', 'revoked', 'starts', 'expires', 'max_uses', 'password_id' ) ) );
			$grant['forms']    = array(
				'receipt'     => $row['id'],
				'effect'      => $row['effect']['id'],
				'revision'    => $row['revision'],
				'operation'   => $binding['operation'],
				'fingerprint' => hash( 'sha256', wp_json_encode( $stable ) ),
				'secret'      => $secret,
			);
		}
		$payment_publication = null;
		if ( $payment_operation ) {
			$row             = $payment_live['receipt'];
			$fingerprint     = VWV_PayPal::vwv_grant_fingerprint( $grant );
			$grant['paypal'] = array(
				'receipt'         => $row['id'],
				'operation'       => $payment_live['operation'],
				'offer_revision'  => $row['offer_revision'],
				'config_revision' => $row['config_revision'],
				'fingerprint'     => $fingerprint,
			);
			$secret          = VWV_Commerce_Runtime::vwv_wrap_link( $payment_state, $payment_operation['handle'], (int) $link_id, $token );
			if ( is_wp_error( $secret ) ) {
				return $secret;
			}
			$publication = array(
				'schema'          => 1,
				'receipt'         => $row['id'],
				'operation'       => $payment_live['operation'],
				'file'            => $row['file'],
				'user'            => $row['user'],
				'offer_revision'  => $row['offer_revision'],
				'config_revision' => $row['config_revision'],
				'grant'           => (int) $link_id,
				'fingerprint'     => $fingerprint,
				'secret'          => $secret,
			);
			update_post_meta( $link_id, '_vwv_link', $grant );
			update_post_meta( $link_id, '_vwv_paypal_publication', $publication );
			$payment_publication = self::vwv_payment_publication( $payment_state, $payment_operation['handle'], (int) $link_id );
			if ( is_wp_error( $payment_publication ) || $payment_publication['grant'] !== $grant || $payment_publication['marker'] !== $publication || $payment_publication['author'] !== $actor ) {
				return self::vwv_payment_error( 'publication' );
			}
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $actor, $link_id, $grant, $operation, $package, $session, $form_operation, $constraints, $form_live, $payment_operation, $payment_live, $payment_publication ) {
				if ( $payment_operation ) {
					$current = self::vwv_payment_current( $state, (int) $id, $payment_operation['handle'], 'grant', true );
					if ( $current instanceof WP_Error || $current['receipt'] !== $payment_live['receipt'] || isset( $state['grants'][ $link_id ] ) ) {
						return self::vwv_payment_error( 'changed' );
					}
				}
				if ( false !== $package && ! $payment_operation ) {
					$allowed = self::vwv_package_issuer( (int) $id, $actor, $session, $package, $state, $grant['mode'] );
					if ( is_wp_error( $allowed ) ) {
						return $allowed;
					}
				}
				if ( $operation ) {
					if ( is_wp_error( VWV_Access_Runtime::vwv_operation_current( $operation['proof'], 'issuance' ) ) ) {
						return new WP_Error( 'vwv_access_issue', __( 'The approved private link request changed before issuance.', 'vaultweave' ) );
					}
					foreach ( $state['grants'] as $existing ) {
						if ( ( $existing['access']['request'] ?? null ) === $grant['access']['request'] && ( $existing['access']['operation'] ?? null ) === $grant['access']['operation'] ) {
							return ( $existing['access']['fingerprint'] ?? null ) === $grant['access']['fingerprint'] ? $state : new WP_Error( 'vwv_access_issue_collision', __( 'The private request operation has a conflicting receipt.', 'vaultweave' ) );
						}
					}
				}
				if ( $form_operation ) {
					$current = self::vwv_form_issue_current( $state, $id, $constraints, $form_operation['proof'], true );
					if ( is_wp_error( $current ) || $current !== $form_live ) {
						return self::vwv_form_error( 'race' );
					}
					$found = self::vwv_form_existing( $state, $id, $current['receipt'] );
					if ( is_wp_error( $found ) ) {
						return $found;
					}
					if ( null !== $found ) {
						$existing = self::vwv_form_grant( $state, $current['receipt'], $found, true );
						return is_wp_error( $existing ) ? $existing : $state;
					}
				}
				$state = self::vwv_issue_account( $state, $actor, (bool) $payment_operation );
				if ( $state instanceof WP_Error ) {
					return $state;
				}
				if ( false === $package && ! $operation && ! $form_operation && 'bearer' === $grant['mode'] ) {
					$policy                   = array_merge( VWV_Policy::vwv_defaults(), $state['policies'][ $id ] ?? array() );
					$policy['allow_bearer']   = true;
					$policy['login_required'] = false;
					$state['policies'][ $id ] = $policy;
				}
				$state['grants'][ $link_id ] = $grant;
				if ( $payment_operation ) {
					$state = VWV_PayPal::vwv_delivery_state(
						$state,
						$payment_operation['handle'],
						'grant',
						'finish',
						array(
							'grant'  => (int) $link_id,
							'secret' => $payment_publication['marker']['secret'],
						)
					);
					if ( $state instanceof WP_Error ) {
						return $state;
					}
				}
				if ( $form_operation ) {
					return $state;
				}
				return self::vwv_issue_notice( $state, (int) $id, (int) $link_id, $grant );
			}
		);
		if ( is_wp_error( $result ) ) {
			update_post_meta( $link_id, '_vwv_link_error', $result->get_error_code() );
			return $result;
		}
		if ( $payment_operation ) {
			$evidence = VWV_PayPal::vwv_delivery_state( $result, $payment_operation['handle'], 'grant', 'evidence' );
			if ( function_exists( 'sodium_memzero' ) ) {
				sodium_memzero( $token );
			}
			return is_wp_error( $evidence ) ? $evidence : array(
				'grant'     => (int) $link_id,
				'operation' => $payment_live['operation'],
			);
		}
		if ( $form_operation ) {
			$found = self::vwv_form_existing( $result, $id, $form_live['receipt'] );
			if ( is_wp_error( $found ) || null === $found ) {
				return self::vwv_form_error( 'uncertain' );
			}
			if ( (int) $found !== $link_id ) {
				update_post_meta( $link_id, '_vwv_link_error', 'vwv_form_grant_superseded' );
			} else {
				update_post_meta( $link_id, '_vwv_link', $grant );
			}
			$valid = self::vwv_form_grant( $result, $form_live['receipt'], $found, true );
			if ( function_exists( 'sodium_memzero' ) ) {
				sodium_memzero( $token );
			}
			return is_wp_error( $valid ) ? $valid : array(
				'grant'     => (int) $found,
				'operation' => $valid['forms']['operation'],
			);
		}
		if ( $operation ) {
			$matches = array();
			foreach ( $result['grants'] as $existing_id => $existing ) {
				if ( ( $existing['access']['request'] ?? null ) === $grant['access']['request'] && ( $existing['access']['operation'] ?? null ) === $grant['access']['operation'] ) {
					$matches[ $existing_id ] = $existing;
				}
			}
			if ( count( $matches ) !== 1 ) {
				return new WP_Error( 'vwv_access_issue_receipt', __( 'The private link receipt is ambiguous and needs review.', 'vaultweave' ) );
			}
			$winning_id = (int) array_key_first( $matches );
			$winning    = $matches[ $winning_id ];
			if ( $winning_id !== $link_id ) {
				update_post_meta( $link_id, '_vwv_link_error', 'vwv_access_issue_superseded' );
				$link_id = $winning_id;
				$grant   = $winning;
				$token   = VWV_Access_Runtime::vwv_open_token( $grant['access']['secret'], $operation['context'], $link_id );
				if ( is_wp_error( $token ) ) {
					return $token;
				}
			}
			if ( $grant['file'] !== $id || ( 'recipient' === $mode ? $user : 0 ) !== $grant['user'] || $grant['mode'] !== $mode || $grant['expires'] !== $expires || $grant['starts'] !== $starts || $grant['max_uses'] !== $max_uses || true === $grant['revoked'] || ! hash_equals( $grant['token_digest'], hash( 'sha256', $token ) ) ) {
				return new WP_Error( 'vwv_access_issue_receipt', __( 'The private link receipt changed and needs review.', 'vaultweave' ) );
			}
		}
		update_post_meta( $link_id, '_vwv_link', $grant );
		return array(
			'id'      => $link_id,
			'url'     => self::vwv_url(
				$id,
				array(
					'grant' => $link_id,
					'token' => $token,
				)
			),
			'expires' => $expires,
		);
	}

	/**
	 * Issues only a fresh committed payment claim through the native engine.
	 *
	 * @since 1.0.0
	 * @param int    $file Exact protected file or virtual package.
	 * @param string $handle Genuine current domain fulfillment capability.
	 * @return array|WP_Error Native grant and operation without a secret URL.
	 */
	public static function vwv_issue_payment( int $file, string $handle ) {
		self::vwv_payment_error( 'prepare', true );
		$state = VWV_Admission::vwv_read();
		$proof = is_wp_error( $state ) ? $state : self::vwv_payment_current( $state, $file, $handle, 'grant' );
		if ( is_wp_error( $proof ) ) {
			return $proof;
		}
		if ( null !== ( $proof['receipt']['delivery'] ?? null ) ) {
			return self::vwv_reconcile_payment( $handle );
		}
		$claimed = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $file, $handle ) {
				$current = self::vwv_payment_current( $candidate, $file, $handle, 'grant' );
				return $current instanceof WP_Error ? $current : VWV_PayPal::vwv_delivery_state( $candidate, $handle, 'grant', 'claim' );
			}
		);
		if ( is_wp_error( $claimed ) ) {
			return $claimed;
		}
		$result = self::vwv_issue_execute( $file, self::vwv_payment_constraints( $proof['receipt'] ), array(), array(), array( 'handle' => $handle ) );
		if ( is_wp_error( $result ) ) {
			self::vwv_payment_uncertain( $handle, 'grant' );
		}
		return $result;
	}

	/**
	 * Recovers one complete authenticated native publication without insertion.
	 *
	 * @since 1.0.0
	 * @param string $handle Fresh genuine grant fulfillment capability.
	 * @return array|WP_Error Existing native grant and original operation.
	 */
	public static function vwv_reconcile_payment( string $handle ) {
		self::vwv_payment_error( 'prepare', true );
		$state = VWV_Admission::vwv_read();
		$proof = is_wp_error( $state ) ? $state : VWV_PayPal::vwv_fulfillment_state( $state, $handle, 'grant' );
		if ( is_wp_error( $proof ) || ! is_array( $proof['receipt']['delivery'] ?? null ) || $proof['receipt']['delivery']['operation'] !== $proof['operation'] || 'grant' !== $proof['receipt']['delivery']['action'] ) {
			return self::vwv_payment_error( 'recovery' );
		}
		$ids = get_posts(
			array(
				'post_type'        => 'vwv_link',
				'post_status'      => 'private',
				'name'             => 'vwv-paypal-' . $proof['operation'],
				'posts_per_page'   => 2,
				'fields'           => 'ids',
				'suppress_filters' => false,
				'no_found_rows'    => true,
			)
		);
		if ( count( $ids ) !== 1 ) {
			return self::vwv_payment_error( 'uncertain' );
		}
		$id          = (int) $ids[0];
		$publication = self::vwv_payment_publication( $state, $handle, $id );
		if ( is_wp_error( $publication ) ) {
			return $publication;
		}
		$expected = $proof['receipt']['delivery'];
		$result   = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $handle, $id, $publication, $expected ) {
				$current = VWV_PayPal::vwv_fulfillment_state( $candidate, $handle, 'grant' );
				if ( $current instanceof WP_Error || $current['receipt']['delivery'] !== $expected || ( isset( $candidate['grants'][ $id ] ) && $candidate['grants'][ $id ] !== $publication['grant'] ) ) {
					return self::vwv_payment_error( 'changed' );
				}
				$first = ! isset( $candidate['grants'][ $id ] );
				if ( $first ) {
					$candidate = self::vwv_issue_account( $candidate, $publication['author'], true );
					if ( $candidate instanceof WP_Error ) {
						return $candidate;
					}
				}
				$candidate['grants'][ $id ] = $publication['grant'];
				$candidate                  = VWV_PayPal::vwv_delivery_state(
					$candidate,
					$handle,
					'grant',
					'finish',
					array(
						'grant'  => $id,
						'secret' => $publication['marker']['secret'],
					)
				);
				return $candidate instanceof WP_Error || ! $first ? $candidate : self::vwv_issue_notice( $candidate, $publication['grant']['file'], $id, $publication['grant'] );
			}
		);
		return is_wp_error( $result ) ? $result : array(
			'grant'     => $id,
			'operation' => $proof['operation'],
		);
	}

	/**
	 * Revokes only the exact genuine payment-derived grant without impersonation.
	 *
	 * @since 1.0.0
	 * @param string $handle Genuine current refund or reversal capability.
	 * @return array|WP_Error Exact revoked native grant and operation.
	 */
	public static function vwv_revoke_payment( string $handle ) {
		self::vwv_payment_error( 'prepare', true );
		$state = VWV_Admission::vwv_read();
		$proof = is_wp_error( $state ) ? $state : VWV_PayPal::vwv_fulfillment_state( $state, $handle, 'revoke' );
		if ( is_wp_error( $proof ) ) {
			return $proof;
		}
		$old = $proof['receipt']['delivery'] ?? null;
		if ( ! is_array( $old ) || $old['grant'] < 1 ) {
			return self::vwv_payment_error( 'revoke' );
		}
		$id          = $old['grant'];
		$publication = self::vwv_payment_publication( $state, $handle, $id, 'revoke' );
		if ( is_wp_error( $publication ) ) {
			return $publication;
		}
		$result = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $handle, $id, $old, $publication ) {
				$current = VWV_PayPal::vwv_fulfillment_state( $candidate, $handle, 'revoke' );
				$grant   = $candidate['grants'][ $id ] ?? null;
				if ( $current instanceof WP_Error || $current['receipt']['delivery'] !== $old || ! is_array( $grant ) || VWV_PayPal::vwv_grant_fingerprint( $grant ) !== $publication['marker']['fingerprint'] || ( $grant['paypal'] ?? null ) !== $publication['grant']['paypal'] ) {
					return self::vwv_payment_error( 'changed' );
				}
				if ( 'grant' === $old['action'] ) {
					$candidate = VWV_PayPal::vwv_delivery_state( $candidate, $handle, 'revoke', 'claim', array( 'expected' => $old ) );
					if ( $candidate instanceof WP_Error ) {
						return $candidate;
					}
				} elseif ( $old['operation'] !== $current['operation'] || ! in_array( $old['status'], array( 'claimed', 'uncertain', 'completed' ), true ) ) {
					return self::vwv_payment_error( 'revoke' );
				}
				$candidate['grants'][ $id ]['revoked'] = true;
				return VWV_PayPal::vwv_delivery_state(
					$candidate,
					$handle,
					'revoke',
					'finish',
					array(
						'grant'  => $id,
						'secret' => '',
					)
				);
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		update_post_meta( $id, '_vwv_link', $result['grants'][ $id ] );
		if ( get_post_meta( $id, '_vwv_link', true ) !== $result['grants'][ $id ] ) {
			return self::vwv_payment_error( 'revoke_publication' );
		}
		return array(
			'grant'     => $id,
			'operation' => $proof['operation'],
		);
	}

	/**
	 * Reuses current domain capability validation for the exact native target.
	 *
	 * @since 1.0.0
	 * @param array  $state Supplied current Admission state.
	 * @param int    $file Exact target file.
	 * @param string $handle Genuine current capability.
	 * @param string $action Fixed native grant or revoke action.
	 * @param bool   $claimed Whether an existing claim is mandatory.
	 * @return array|WP_Error Current genuine receipt and operation.
	 */
	private static function vwv_payment_current( array $state, int $file, string $handle, string $action, bool $claimed = false ) {
		$proof = VWV_PayPal::vwv_fulfillment_state( $state, $handle, $action );
		if ( $proof instanceof WP_Error || $file < 1 || $proof['receipt']['file'] !== $file || $proof['receipt']['user'] < 1 ) {
			return self::vwv_payment_error( 'target' );
		}
		$delivery = $proof['receipt']['delivery'] ?? null;
		if ( $claimed && ( ! is_array( $delivery ) || $delivery['operation'] !== $proof['operation'] || $delivery['action'] !== $action || ! in_array( $delivery['status'], array( 'claimed', 'uncertain' ), true ) ) ) {
			return self::vwv_payment_error( 'claim' );
		}
		return $proof;
	}

	/**
	 * Derives native constraints from an already validated immutable paid row.
	 *
	 * @since 1.0.0
	 * @param array $row Genuine current domain receipt.
	 * @return array Exact existing native issue constraints.
	 */
	private static function vwv_payment_constraints( array $row ) {
		return array(
			'mode'     => 'recipient',
			'user'     => $row['user'],
			'expires'  => $row['offer']['expires_after'] ? $row['paid'] + $row['offer']['expires_after'] : 0,
			'starts'   => 0,
			'max_uses' => 0,
		);
	}

	/**
	 * Authenticates one actual complete native publication outside Admission CAS.
	 *
	 * @since 1.0.0
	 * @param array  $state Current genuine payment state.
	 * @param string $handle Genuine current fulfillment capability.
	 * @param int    $id Actual native post identifier.
	 * @param string $action Fixed current grant or revoke action.
	 * @return array|WP_Error Exact native publication snapshot without plaintext.
	 */
	private static function vwv_payment_publication( array $state, string $handle, int $id, string $action = 'grant' ) {
		$proof = VWV_PayPal::vwv_fulfillment_state( $state, $handle, $action );
		if ( is_wp_error( $proof ) || $id < 1 ) {
			return self::vwv_payment_error( 'publication' );
		}
		$row       = $proof['receipt'];
		$operation = hash( 'sha256', $row['id'] . ':' . $row['file'] . ':' . $row['user'] . ':' . $row['offer_revision'] . ':grant' );
		$post      = get_post( $id );
		$grant     = get_post_meta( $id, '_vwv_link', true );
		$marker    = get_post_meta( $id, '_vwv_paypal_publication', true );
		if ( ! $post instanceof WP_Post || (int) $post->ID !== $id || 'vwv_link' !== $post->post_type || 'private' !== $post->post_status || 'vwv-paypal-' . $operation !== $post->post_name || ! ctype_digit( (string) $post->post_author ) || ! is_array( $grant ) || ! is_array( $marker ) || count( $marker ) !== 10 || ! is_string( $marker['secret'] ?? null ) ) {
			return self::vwv_payment_error( 'publication' );
		}
		$fingerprint = VWV_PayPal::vwv_grant_fingerprint( $grant );
		$expected    = array(
			'schema'          => 1,
			'receipt'         => $row['id'],
			'operation'       => $operation,
			'file'            => $row['file'],
			'user'            => $row['user'],
			'offer_revision'  => $row['offer_revision'],
			'config_revision' => $row['config_revision'],
			'grant'           => $id,
			'fingerprint'     => $fingerprint,
			'secret'          => $marker['secret'],
		);
		if ( $marker !== $expected || ( $grant['file'] ?? null ) !== $row['file'] || ( $grant['user'] ?? null ) !== $row['user'] ) {
			return self::vwv_payment_error( 'publication' );
		}
		$token = VWV_Commerce_Runtime::vwv_open_link( $state, $handle, $id, $marker['secret'] );
		$valid = is_string( $token ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $token ) && is_string( $grant['token_digest'] ?? null ) && hash_equals( $grant['token_digest'], hash( 'sha256', $token ) );
		if ( is_string( $token ) && function_exists( 'sodium_memzero' ) ) {
			sodium_memzero( $token );
		}
		return $valid ? array(
			'grant'  => $grant,
			'marker' => $marker,
			'author' => (int) $post->post_author,
		) : self::vwv_payment_error( 'secret' );
	}

	/**
	 * Retains an existing ambiguous claim without resetting its operation.
	 *
	 * @since 1.0.0
	 * @param string $handle Genuine current capability.
	 * @param string $action Fixed grant or revoke action.
	 * @return void
	 */
	private static function vwv_payment_uncertain( string $handle, string $action ) {
		VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $handle, $action ) {
				return VWV_PayPal::vwv_delivery_state( $candidate, $handle, $action, 'uncertain' );
			}
		);
	}

	/**
	 * Prepares translated text outside CAS and builds hook-free candidate errors.
	 *
	 * @since 1.0.0
	 * @param string $code Internal failure category without secret data.
	 * @param bool   $prepare Whether this is the outside native entry point.
	 * @return WP_Error Safe publication error without observer callbacks.
	 */
	private static function vwv_payment_error( string $code, bool $prepare = false ) {
		static $message = '';
		if ( $prepare ) {
			$message = __( 'The paid private link could not be verified. Its existing operation is retained for review.', 'vaultweave' );
		}
		$error = new WP_Error();
		$error->errors[ 'vwv_payment_native_' . $code ] = array( $message );
		return $error;
	}

	/**
	 * Reuses the native issuance allowance for ordinary and recovered grants.
	 *
	 * @since 1.0.0
	 * @param array $state Current supplied native publication candidate.
	 * @param int   $actor Actual original native executor.
	 * @param bool  $payment Whether to use the prepared payment error boundary.
	 * @return array|WP_Error Same issuance counter or its existing limit failure.
	 */
	private static function vwv_issue_account( array $state, int $actor, bool $payment = false ) {
		$window = (int) floor( time() / MINUTE_IN_SECONDS );
		$issue  = $state['usage']['issuance'][ $actor ] ?? array(
			'window' => $window,
			'count'  => 0,
		);
		if ( $issue['window'] !== $window ) {
			$issue = array(
				'window' => $window,
				'count'  => 0,
			);
		}
		if ( $issue['count'] >= 100 ) {
			return $payment ? self::vwv_payment_error( 'limit' ) : new WP_Error( 'vwv_issue_limit', __( 'The private-link issue limit is 100 per minute. Please try again after the reset.', 'vaultweave' ) );
		}
		++$issue['count'];
		$state['usage']['issuance'][ $actor ] = $issue;
		return $state;
	}

	/**
	 * Reuses the actual assignment notice producer at first grant publication.
	 *
	 * @since 1.0.0
	 * @param array $state Current native grant publication candidate.
	 * @param int   $file Exact native protected file.
	 * @param int   $id Actual native grant identifier.
	 * @param array $grant Exact native grant row.
	 * @return array|WP_Error Existing notice candidate or unchanged bearer state.
	 */
	private static function vwv_issue_notice( array $state, int $file, int $id, array $grant ) {
		return 'recipient' === $grant['mode'] ? VWV_Workflows::vwv_notice_candidate(
			$state,
			array(
				'kind'      => 'assignment',
				'file'      => $file,
				'scope'     => 'file',
				'target'    => $file,
				'operation' => (string) $id,
				'grant'     => $id,
			)
		) : $state;
	}

	/**
	 * Revokes a specific grant through the shared admission boundary.
	 *
	 * @since 1.0.0
	 * @param int $grant_id Private link ID.
	 * @return array|WP_Error
	 */
	public static function vwv_revoke( $grant_id ) {
		$actor = get_current_user_id();
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $grant_id, $actor ) {
				$grant = $state['grants'][ $grant_id ] ?? null;
				if ( ! is_array( $grant ) ) {
					return new WP_Error( 'vwv_missing_link', __( 'The private link is unavailable.', 'vaultweave' ) );
				}
				$record = VWV_Store::vwv_record( $grant['file'] );
				if ( is_wp_error( $record ) || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || $actor !== $record['owner'] ) ) ) {
					return new WP_Error( 'vwv_forbidden', __( 'You cannot revoke this private link.', 'vaultweave' ) );
				}
				$state['grants'][ $grant_id ]['revoked'] = true;
				return $state;
			}
		);
	}

	/**
	 * Normalizes a single byte range without integer overflow.
	 *
	 * @since 1.0.0
	 * @param string $header Range header.
	 * @param int    $size Existing file length.
	 * @return array|WP_Error Offset, length and response status.
	 */
	public static function vwv_range( $header, $size ) {
		$full = array(
			'offset' => 0,
			'length' => $size,
			'status' => 200,
		);
		if ( '' === $header || str_contains( $header, ',' ) || ! str_starts_with( $header, 'bytes=' ) ) {
			return $full;
		}
		if ( ! preg_match( '/^bytes=(\d*)-(\d*)$/D', $header, $matches ) || ( '' === $matches[1] && '' === $matches[2] ) || $size < 1 ) {
			return new WP_Error( 'vwv_range', __( 'The requested byte range is unavailable.', 'vaultweave' ) );
		}
		foreach ( array( 1, 2 ) as $part ) {
			if ( '' !== $matches[ $part ] ) {
				$matches[ $part ] = ltrim( $matches[ $part ], '0' );
				$matches[ $part ] = '' === $matches[ $part ] ? '0' : $matches[ $part ];
			}
			if ( '' !== $matches[ $part ] && ( strlen( $matches[ $part ] ) > strlen( (string) PHP_INT_MAX ) || false === filter_var( $matches[ $part ], FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => 0 ) ) ) ) ) {
				return new WP_Error( 'vwv_range', __( 'The requested byte range is unavailable.', 'vaultweave' ) );
			}
		}
		if ( '' === $matches[1] ) {
			$suffix = (int) $matches[2];
			if ( $suffix < 1 ) {
				return new WP_Error( 'vwv_range', __( 'The requested byte range is unavailable.', 'vaultweave' ) );
			}
			$length = min( $size, $suffix );
			return array(
				'offset' => $size - $length,
				'length' => $length,
				'status' => 206,
			);
		}
		$start = (int) $matches[1];
		$end   = '' === $matches[2] ? $size - 1 : min( $size - 1, (int) $matches[2] );
		if ( $start >= $size || $end < $start ) {
			return new WP_Error( 'vwv_range', __( 'The requested byte range is unavailable.', 'vaultweave' ) );
		}
		return array(
			'offset' => $start,
			'length' => $end - $start + 1,
			'status' => 206,
		);
	}

	/**
	 * Handles the controlled frontend route before theme rendering.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_route() {
		$id = self::vwv_native_input( 'vwv_download', FILTER_VALIDATE_INT );
		if ( ! $id || $id < 1 ) {
			return;
		}
		$method = null !== self::$vwv_private_entry ? 'get' : ( isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '' );
		if ( ! in_array( $method, array( 'get', 'head' ), true ) ) {
			status_header( 405 );
			header( 'Allow: GET, HEAD' );
			exit;
		}
		$package = self::vwv_package_record( $id );
		if ( is_wp_error( $package ) ) {
			self::vwv_package_fail( $id, $package );
		}
		if ( false !== $package ) {
			$started = false;
			$result  = self::vwv_package_route( $id, $package, $method, $started );
			if ( is_wp_error( $result ) && ! $started ) {
				self::vwv_package_fail( $id, $result );
			}
			exit;
		}
		if ( null !== self::vwv_native_input( 'vwv_entry', FILTER_UNSAFE_RAW ) || null !== self::vwv_native_input( 'vwv_entries', FILTER_UNSAFE_RAW ) || isset( $_SERVER['HTTP_X_VAULTWEAVE_PACKAGE_ACCESS'] ) ) {
			self::vwv_package_fail( $id, self::vwv_package_error( 'selection', 400 ) );
		}
		$user_id  = get_current_user_id();
		$state    = VWV_Admission::vwv_read();
		$claims   = array();
		$grant    = array();
		$grant_id = self::vwv_native_input( 'vwv_grant', FILTER_VALIDATE_INT );
		$grant_id = $grant_id && $grant_id > 0 ? (string) $grant_id : '';
		if ( is_wp_error( $state ) ) {
			self::vwv_deny( $id, $state );
		}
		if ( $grant_id ) {
			$token = self::vwv_native_input( 'vwv_token', FILTER_UNSAFE_RAW );
			$grant = $state['grants'][ $grant_id ] ?? null;
			if ( ! is_string( $token ) || ! preg_match( '/^[a-f0-9]{64}$/D', $token ) || ! is_array( $grant ) || (int) $grant['file'] !== $id || ! hash_equals( $grant['token_digest'], hash( 'sha256', $token ) ) || $grant['revoked'] || ( 0 === $grant['expires'] ? ! array_key_exists( 'paypal', $grant ) : time() >= $grant['expires'] ) || time() < $grant['starts'] || ( $grant['user'] && $user_id !== $grant['user'] ) ) {
				self::vwv_deny( $id, new WP_Error( 'vwv_invalid_link', __( 'The private link is unavailable.', 'vaultweave' ) ) );
			}
			if ( array_key_exists( 'paypal', $grant ) && ( ! is_callable( array( 'VWV_PayPal', 'vwv_payment_evidence' ) ) || VWV_PayPal::vwv_payment_evidence( $state, (int) $grant_id ) instanceof WP_Error ) ) {
				self::vwv_deny( $id, new WP_Error( 'vwv_invalid_link', __( 'The private link is unavailable.', 'vaultweave' ) ) );
			}
			$uses = $state['usage']['scopes'][ 'link:' . $grant_id ]['count'] ?? 0;
			if ( $grant['max_uses'] && $uses >= $grant['max_uses'] ) {
				self::vwv_deny( $id, new WP_Error( 'vwv_link_exhausted', __( 'The private link allowance is exhausted.', 'vaultweave' ) ) );
			}
			$claims = array(
				'grant_id' => $grant_id,
				'bearer'   => 'bearer' === $grant['mode'],
			);
		}
		$prepared = is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ? VWV_Commerce_Runtime::vwv_prepare_consumer( array( $id ) ) : new WP_Error( 'vwv_purchase_unavailable', __( 'Current paid access preparation is unavailable.', 'vaultweave' ) );
		$state    = VWV_Admission::vwv_read();
		if ( is_wp_error( $prepared ) || is_wp_error( $state ) || get_current_user_id() !== $user_id ) {
			self::vwv_deny( $id, is_wp_error( $prepared ) ? $prepared : new WP_Error( 'vwv_invalid_link', __( 'The private link is unavailable.', 'vaultweave' ) ) );
		}
		if ( $grant_id ) {
			$grant = self::vwv_package_grant( $state, $id, $user_id, $grant_id, $token );
			if ( is_wp_error( $grant ) ) {
				self::vwv_deny( $id, $grant );
			}
		}
		$gates = VWV_Access_UI::vwv_claims( $id, $user_id, $grant_id );
		if ( is_wp_error( $gates ) ) {
			self::vwv_deny( $id, $gates );
		}
		$context = VWV_Policy::vwv_context( $id, $user_id, array_merge( $claims, $gates ) );
		if ( is_wp_error( $context ) ) {
			self::vwv_deny( $id, $context );
		}
		$permission = VWV_Policy::vwv_with_entitlements(
			$state,
			array(
				array(
					'file' => $id,
					'user' => $user_id,
				),
			),
			static function () use ( $state, $id, $user_id, $context ) {
				return VWV_Policy::vwv_check_state( $state, $id, $user_id, $context );
			}
		);
		if ( is_wp_error( $permission ) ) {
			self::vwv_deny( $id, $permission );
		}
		$version = self::vwv_native_input( 'vwv_version', FILTER_UNSAFE_RAW );
		$member  = self::vwv_native_input( 'vwv_member', FILTER_UNSAFE_RAW );
		foreach ( array( $version, $member ) as $identifier ) {
			if ( $identifier && ! preg_match( '/^[a-f0-9]{24}$/D', $identifier ) ) {
				self::vwv_deny( $id, new WP_Error( 'vwv_version', __( 'The file version is unavailable.', 'vaultweave' ) ) );
			}
		}
		$viewer   = '1' === self::vwv_native_input( 'vwv_viewer', FILTER_UNSAFE_RAW );
		$delivery = array(
			'method'   => $method,
			'grant_id' => $grant_id,
			'grant'    => $grant,
			'member'   => $member,
			'viewer'   => $viewer,
			'inline'   => $viewer || '1' === self::vwv_native_input( 'vwv_inline', FILTER_UNSAFE_RAW ),
		);
		if ( self::vwv_try_signed( $id, $version ? $version : '', $member ? $member : '', $context, $delivery ) ) {
			exit;
		}
		$started = false;
		$result  = VWV_File_Runtime::vwv_with_plaintext(
			$id,
			$version ? $version : '',
			$member ? $member : '',
			$viewer ? 'viewer' : 'stream',
			$context,
			static function ( array $file ) use ( $id, $context, $delivery, &$started ) {
				return self::vwv_stream( $id, $file, $context, $delivery, $started );
			}
		);
		if ( is_wp_error( $result ) && ! $started ) {
			self::vwv_deny( $id, $result );
		}
		exit;
	}

	/**
	 * Issues an explicitly eligible provider URL without local stream accounting.
	 *
	 * Host failures retain the independently authorized controlled route. Provider
	 * URLs remain request-local; a redirect proves issuance, not received bytes.
	 *
	 * @since 1.0.0
	 * @param int    $id Actual protected file.
	 * @param string $version Exact native version or current selection.
	 * @param string $member Exact native member or primary selection.
	 * @param array  $context Existing sealed Policy context.
	 * @param array  $delivery Validated ordinary transport facts.
	 * @return bool Whether a private redirect response was committed.
	 */
	private static function vwv_try_signed( $id, $version, $member, array $context, array $delivery ) {
		if ( 'get' !== $delivery['method'] || '' !== $delivery['grant_id'] || ! empty( $delivery['grant'] ) || $delivery['viewer'] || $delivery['inline'] || isset( $delivery['package'] ) || headers_sent() || ! is_callable( array( 'VWV_Remote_Host', 'vwv_signed' ) ) ) {
			return false;
		}
		foreach ( array( 'HTTP_RANGE', 'HTTP_IF_RANGE', 'HTTP_IF_NONE_MATCH', 'HTTP_IF_MODIFIED_SINCE', 'HTTP_IF_MATCH', 'HTTP_IF_UNMODIFIED_SINCE' ) as $header ) {
			if ( isset( $_SERVER[ $header ] ) ) {
				return false;
			}
		}
		$signed = VWV_Remote_Host::vwv_signed( $id, $version, $member, $context, 300 );
		if ( is_wp_error( $signed ) || ! is_array( $signed ) || array_diff( array_keys( $signed ), array( 'url', 'expires_at', 'reusable' ) ) || true !== ( $signed['reusable'] ?? null ) || ! is_int( $signed['expires_at'] ?? null ) || $signed['expires_at'] <= time() || $signed['expires_at'] > time() + 300 || ! is_string( $signed['url'] ?? null ) || strlen( $signed['url'] ) > 16384 || preg_match( '/[\x00-\x20\x7f\\\\]/', $signed['url'] ) ) {
			return false;
		}
		$parts = wp_parse_url( $signed['url'] );
		if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? '' ) || empty( $parts['host'] ) || array_intersect( array_keys( $parts ), array( 'user', 'pass', 'fragment' ) ) || false === filter_var( $signed['url'], FILTER_VALIDATE_URL ) || headers_sent() ) {
			return false;
		}
		nocache_headers();
		status_header( 302 );
		header( 'Cache-Control: private, no-store, max-age=0' );
		header( 'Pragma: no-cache' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Location: ' . $signed['url'], true, 302 );
		return true;
	}

	/**
	 * Identifies the reviewed native callback transport composition for the issuer.
	 *
	 * This generation identifies source and route wiring, not HTTP denial proof.
	 * The boundary issuer separately verifies the actual native mapping and rules.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error Current composition generation or missing wiring.
	 */
	public static function vwv_runtime_generation() {
		if ( 0 !== has_action( 'template_redirect', array( __CLASS__, 'vwv_route' ) ) ) {
			return new WP_Error( 'vwv_delivery_composition', __( 'Protected delivery is not connected to its native route.', 'vaultweave' ) );
		}
		$hashes = array();
		foreach ( array( __FILE__, VWV_FILE, VWV_PATH . 'includes/class-vwv-file-runtime.php', VWV_PATH . 'includes/class-vwv-file-services.php' ) as $source ) {
			$digest = is_file( $source ) && is_readable( $source ) ? hash_file( 'sha256', $source ) : false;
			if ( ! is_string( $digest ) || ! preg_match( '/^[a-f0-9]{64}$/D', $digest ) ) {
				return new WP_Error( 'vwv_delivery_composition', __( 'The current protected delivery composition could not be verified.', 'vaultweave' ) );
			}
			$hashes[] = $digest;
		}
		return hash( 'sha256', wp_json_encode( $hashes ) );
	}

	/**
	 * Sends verified bytes within their synchronous private acquisition lifetime.
	 *
	 * The caller exits only after FileRuntime releases any generated plaintext.
	 * No acquired path or stream handle is returned or retained by this method.
	 *
	 * @since 1.0.0
	 * @param int   $id Actual protected file.
	 * @param array $file Verified final byte descriptor.
	 * @param array $context Existing sealed Policy context.
	 * @param array $delivery Validated native transport and grant facts.
	 * @param bool  $started Whether response headers or bytes were committed.
	 * @return true|WP_Error Pathless response outcome or pre-response failure.
	 */
	private static function vwv_stream( $id, array $file, array $context, array $delivery, &$started ) {
		$method             = $delivery['method'];
		$grant_id           = $delivery['grant_id'];
		$grant              = $delivery['grant'];
		$member             = $delivery['member'];
		$user_id            = get_current_user_id();
		$package            = isset( $delivery['package'] );
		$completion_binding = ! $package && ( $file['completion_binding'] ?? null ) instanceof stdClass && ! get_object_vars( $file['completion_binding'] ) ? $file['completion_binding'] : null;
		$etag               = '"' . $file['sha256'] . '"';
		$header             = isset( $_SERVER['HTTP_RANGE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_RANGE'] ) ) : '';
		$if_range           = isset( $_SERVER['HTTP_IF_RANGE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_IF_RANGE'] ) ) : '';
		if ( ! $file['ranges'] || ( $package && true === $delivery['one_use'] ) || ( $grant_id && 1 === $grant['max_uses'] ) || ( $if_range && $etag !== $if_range ) ) {
			$header = '';
		}
		$range = self::vwv_range( $header, $file['size'] );
		if ( is_wp_error( $range ) ) {
			$started = true;
			status_header( 416 );
			header( 'Content-Range: bytes */' . $file['size'] );
			nocache_headers();
			return true;
		}
		try {
			$input = $package ? ( $file['stream'] ?? null ) : new SplFileObject( $file['absolute_path'], 'rb' );
			if ( ! $input instanceof SplFileObject ) {
				return self::vwv_package_error( 'pinned_stream' );
			}
			if ( 0 !== $input->fseek( $range['offset'] ) || $input->fstat()['size'] !== $file['size'] ) {
				return new WP_Error( 'vwv_open', __( 'The protected file could not be opened safely.', 'vaultweave' ) );
			}
			$output = new SplFileObject( 'php://output', 'wb' );
		} catch ( RuntimeException $exception ) {
			return new WP_Error( 'vwv_open', __( 'The protected file could not be opened safely.', 'vaultweave' ) );
		}
		$targets = self::vwv_stream_targets( $id, $file, $package );
		if ( is_wp_error( $targets ) ) {
			return $targets;
		}
		$batches  = self::vwv_stream_prepare( $id, $file, $package );
		$state    = VWV_Admission::vwv_read();
		$plan     = is_wp_error( $state ) ? $state : self::vwv_stream_plan( $state, $id, $user_id, $context, $delivery, $range, $targets );
		$identity = $package ? null : VWV_File_Runtime::vwv_identity( $id, $file['version'], $file['member'] ?? '' );
		if ( is_wp_error( $batches ) || is_wp_error( $plan ) || is_wp_error( $identity ) ) {
			return is_wp_error( $batches ) ? $batches : ( is_wp_error( $plan ) ? $plan : $identity );
		}
		$observation = array(
			'user'     => wp_get_current_user(),
			'session'  => wp_get_session_token(),
			'cookie'   => self::vwv_stream_cookie(),
			'stat'     => $input->fstat(),
			'identity' => $identity,
			'targets'  => $targets,
		);
		if ( get_current_user_id() !== $user_id || is_wp_error( $observation['cookie'] ) ) {
			return self::vwv_package_error( 'stream_actor' );
		}
		$request_id = bin2hex( random_bytes( 16 ) );
		if ( 'head' !== $method ) {
			$reservation = $package ? VWV_Admission::vwv_reserve_package( $id, $user_id, $delivery['package'], $range, $request_id ) : VWV_Admission::vwv_reserve( $id, $user_id, $range['length'], $grant_id, $context, $request_id );
			if ( is_wp_error( $reservation ) ) {
				return $reservation;
			}
		}
		$session = 'head' === $method ? null : ( $reservation['sessions'][ $request_id ] ?? null );
		$check   = self::vwv_stream_current( $id, $file, $context, $delivery, $range, $user_id, $input, $observation, $plan, $request_id, $session, $batches );
		if ( is_wp_error( $check ) ) {
			if ( null !== $session ) {
				self::vwv_stream_settle( $request_id, $session, 0 );
			}
			return $check;
		}
		$started = true;
		status_header( $range['status'] );
		header( 'Cache-Control: private, no-store, max-age=0' );
		header( 'Pragma: no-cache' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Accept-Ranges: ' . ( $file['ranges'] ? 'bytes' : 'none' ) );
		header( 'Content-Type: ' . $file['mime'] );
		header( 'Content-Length: ' . $range['length'] );
		header( 'ETag: ' . $etag );
		$filename = preg_replace( '/[^\x20-\x7E]|["\\\\]/', '_', $file['name'] );
		$inline   = $delivery['inline'];
		header( 'Content-Disposition: ' . ( $inline ? 'inline' : 'attachment' ) . '; filename="' . $filename . '"; filename*=UTF-8\'\'' . rawurlencode( $file['name'] ) );
		if ( 'text/html' === $file['mime'] ) {
			header( "Content-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:" );
		}
		if ( 206 === $range['status'] ) {
			header( 'Content-Range: bytes ' . $range['offset'] . '-' . ( $range['offset'] + $range['length'] - 1 ) . '/' . $file['size'] );
		}
		if ( 'head' === $method ) {
			$event_data = array(
				'file'      => $id,
				'version'   => $file['version'],
				'link'      => (int) $grant_id,
				'actor'     => $user_id,
				'recipient' => $grant_id ? $grant['user'] : $user_id,
				'outcome'   => 'head',
				'bytes'     => 0,
				'method'    => 'HEAD',
				'delivery'  => $package && $member ? 'member' : ( 206 === $range['status'] ? 'range' : 'full' ),
			);
			$event      = $package ? self::vwv_package_event( $event_data ) : VWV_Store::vwv_event( $event_data );
			if ( $package && is_wp_error( $event ) ) {
				return $event;
			}
			return true;
		}
		$emitted            = 0;
		$finished           = false;
		$settlement         = null;
		$event              = null;
		$stream_error       = null;
		$completion_allowed = true;
		$rate               = $reservation['sessions'][ $request_id ]['rate'];
		$stream_started     = hrtime( true );
		register_shutdown_function(
			static function () use ( $request_id, $session, &$emitted, &$finished ) {
				if ( ! $finished ) {
					self::vwv_stream_settle( $request_id, $session, $emitted );
				}
			}
		);
		try {
			while ( $emitted < $range['length'] && ! $input->eof() && ! connection_aborted() ) {
				$chunk = $input->fread( min( 65536, $range['length'] - $emitted, $rate ? $rate : 65536 ) );
				if ( '' === $chunk ) {
					break;
				}
				$written      = 0;
				$chunk_length = strlen( $chunk );
				if ( $rate ) {
					$deadline = ( $emitted + $chunk_length ) / $rate;
					while ( ! connection_aborted() ) {
						$remaining = $deadline - ( hrtime( true ) - $stream_started ) / 1000000000;
						if ( $remaining <= 0 ) {
							break;
						}
						usleep( (int) min( 50000, max( 1, ceil( $remaining * 1000000 ) ) ) );
					}
					if ( connection_aborted() ) {
						break;
					}
				}
				while ( $written < $chunk_length ) {
					$check = self::vwv_stream_current( $id, $file, $context, $delivery, $range, $user_id, $input, $observation, $plan, $request_id, $session, $batches );
					if ( is_wp_error( $check ) ) {
						$stream_error = $check;
						break 2;
					}
					$count = $output->fwrite( substr( $chunk, $written ) );
					if ( $count < 1 ) {
						break 2;
					}
					$written += $count;
					$emitted += $count;
				}
				flush();
			}
			if ( null !== $completion_binding && null === $stream_error && ! connection_aborted() && $emitted === $range['length'] ) {
				$check = self::vwv_stream_current( $id, $file, $context, $delivery, $range, $user_id, $input, $observation, $plan, $request_id, $session, $batches );
				if ( is_wp_error( $check ) ) {
					$stream_error = $check;
				}
			}
		} catch ( RuntimeException $exception ) {
			$completion_allowed = false;
			$finished           = false;
		} finally {
			$binding      = $completion_allowed && null === $stream_error && ! connection_aborted() && $emitted === $range['length'] ? $completion_binding : null;
			$settlement   = self::vwv_stream_settle( $request_id, $session, $emitted, $binding );
			$finished     = ! is_wp_error( $settlement );
			$notice_proof = false === ( $delivery['viewer'] ?? null ) && $emitted > 0 && $emitted === $range['length'] && $finished ? VWV_Workflows::vwv_download_begin( $request_id ) : null;
			$event_data   = array(
				'file'       => $id,
				'version'    => $file['version'],
				'link'       => (int) $grant_id,
				'actor'      => $user_id,
				'recipient'  => $grant_id ? $grant['user'] : $user_id,
				'method'     => 'GET',
				'delivery'   => $member ? 'member' : ( 206 === $range['status'] ? ( $range['offset'] > 0 ? 'resume' : 'range' ) : 'full' ),
				'outcome'    => $emitted === $range['length'] && $finished ? 'success' : 'error',
				'reason'     => ! $finished ? 'settlement' : ( $emitted === $range['length'] ? 'delivered' : 'incomplete' ),
				'bytes'      => $emitted,
				'request_id' => $request_id,
			);
			$event        = $package ? self::vwv_package_event( $event_data ) : VWV_Store::vwv_event( $event_data );
			if ( is_string( $notice_proof ) && is_int( $event ) && $event > 0 ) {
				VWV_Workflows::vwv_download_notice( $event, $notice_proof );
			}
		}
		return is_wp_error( $settlement ) ? $settlement : ( is_wp_error( $stream_error ) ? $stream_error : ( $package && is_wp_error( $event ) ? $event : ( $settlement instanceof VWV_Admission ? $settlement : true ) ) );
	}

	/**
	 * Resolves exact native selected targets without observing provider authority.
	 *
	 * @since 1.0.0
	 * @param int   $id Protected parent or file.
	 * @param array $file Verified byte descriptor.
	 * @param bool  $package Whether native package selection applies.
	 * @return array|WP_Error Exact deduplicated server-selected targets.
	 */
	private static function vwv_stream_targets( $id, array $file, $package ) {
		$targets = array( $id );
		if ( $package ) {
			$definition = self::vwv_package_record( $id );
			$selection  = $file['selection'] ?? null;
			if ( ! is_array( $definition ) || ! is_array( $selection ) || ! array_is_list( $selection ) || ! $selection || count( $selection ) > 100 || count( array_unique( $selection, SORT_REGULAR ) ) !== count( $selection ) ) {
				return self::vwv_package_error( 'stream_selection' );
			}
			$entries = array_column( $definition['members'], null, 'id' );
			foreach ( $selection as $entry ) {
				if ( ! is_string( $entry ) || ! isset( $entries[ $entry ] ) ) {
					return self::vwv_package_error( 'stream_selection' );
				}
				$targets[] = $entries[ $entry ]['file'];
			}
		}
		return array_values( array_unique( $targets ) );
	}

	/**
	 * Prepares exact selected commerce targets without enlarging Runtime bounds.
	 *
	 * @since 1.0.0
	 * @param int   $id Protected parent or file.
	 * @param array $file Verified byte descriptor.
	 * @param bool  $package Whether existing package proof applies.
	 * @return array|WP_Error Genuine sticky target batches.
	 */
	private static function vwv_stream_prepare( $id, array $file, $package ) {
		$targets = self::vwv_stream_targets( $id, $file, $package );
		if ( is_wp_error( $targets ) ) {
			return $targets;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$files     = array();
		$selectors = array();
		foreach ( $targets as $target ) {
			if ( ! is_callable( array( 'VWV_Commerce_Runtime', 'vwv_requirements' ) ) ) {
				return self::vwv_package_error( 'stream_composition' );
			}
			$required = VWV_Commerce_Runtime::vwv_requirements( $state, $target );
			if ( is_wp_error( $required ) ) {
				return $required;
			}
			if ( ! $required['commerce'] && ! $required['paypal'] ) {
				continue;
			}
			$files[] = $target;
			if ( $required['paypal'] ) {
				$known  = VWV_Commerce_Runtime::vwv_prepared_context( $target );
				$limits = is_wp_error( $known ) ? $known : VWV_Commerce_Runtime::vwv_limits_candidate( $state, $target, get_current_user_id(), $known );
				if ( ! is_wp_error( $limits ) ) {
					foreach ( $limits as $limit ) {
						if ( str_starts_with( $limit['key'], 'paypal:' ) ) {
							$receipt = VWV_PayPal::vwv_receipt_state( $state, substr( $limit['key'], 7 ) );
							if ( is_wp_error( $receipt ) || $receipt['file'] !== $target || get_current_user_id() !== $receipt['user'] || isset( $selectors[ $target ] ) ) {
								return self::vwv_package_error( 'stream_receipt' );
							}
							$selectors[ $target ] = $receipt['id'];
						}
					}
				}
			}
		}
		$batches = array();
		foreach ( array_chunk( $files, 100 ) as $batch ) {
			$selected = array_intersect_key( $selectors, array_flip( $batch ) );
			$prepared = VWV_Commerce_Runtime::vwv_refresh_stream( $batch, $selected );
			if ( is_wp_error( $prepared ) ) {
				return $prepared;
			}
			$batches[] = array(
				'files'     => $batch,
				'selectors' => $selected,
				'context'   => $prepared['context'],
			);
		}
		return $batches;
	}

	/**
	 * Reuses native permission and accounting-plan algorithms outside CAS.
	 *
	 * @since 1.0.0
	 * @param array $state Current state or own-use-only local projection.
	 * @param int   $id Protected file.
	 * @param int   $actor Original native actor.
	 * @param array $context Original sealed context.
	 * @param array $delivery Native transport facts.
	 * @param array $range Original selected range.
	 * @param array $targets Exact server-selected native file IDs.
	 * @return array|WP_Error Existing exact native accounting plan.
	 */
	private static function vwv_stream_plan( array $state, $id, $actor, array $context, array $delivery, array $range, array $targets ) {
		if ( ! is_callable( array( 'VWV_Policy', 'vwv_with_entitlements' ) ) ) {
			return self::vwv_package_error( 'stream_entitlements' );
		}
		$subjects = array();
		foreach ( $targets as $target ) {
			$subjects[] = array(
				'file' => $target,
				'user' => $actor,
			);
		}
		return VWV_Policy::vwv_with_entitlements(
			$state,
			$subjects,
			static function () use ( $state, $id, $actor, $context, $delivery, $range ) {
				if ( isset( $delivery['package'] ) ) {
					return VWV_Packages::vwv_admission( $delivery['package'], $state, $actor, $range );
				}
				$allowed = VWV_Policy::vwv_check_state( $state, $id, $actor, $context );
				$limits  = true === $allowed ? VWV_Policy::vwv_limits( $state, $id, $actor, $context ) : $allowed;
				$rate    = VWV_Policy::vwv_rate( $state, $id );
				if ( is_wp_error( $allowed ) || is_wp_error( $limits ) || is_wp_error( $rate ) ) {
					return is_wp_error( $allowed ) ? $allowed : ( is_wp_error( $limits ) ? $limits : $rate );
				}
				if ( $delivery['grant_id'] ) {
					$grant    = $state['grants'][ $delivery['grant_id'] ];
					$limits[] = array(
						'key'        => 'link:' . $delivery['grant_id'],
						'count'      => $grant['max_uses'],
						'bytes'      => 0,
						'period'     => 0,
						'concurrent' => 0,
					);
				}
				return array(
					'file'   => $id,
					'user'   => $actor,
					'grant'  => $delivery['grant_id'],
					'bytes'  => $range['length'],
					'rate'   => $rate,
					'limits' => $limits,
				);
			}
		);
	}

	/**
	 * Validates the original live reservation before projecting its own use.
	 *
	 * @since 1.0.0
	 * @param array  $state Actual current Admission state.
	 * @param string $request Original server request identifier.
	 * @param array  $session Exact actual committed session.
	 * @return array|WP_Error Local own-password-use projection only.
	 */
	private static function vwv_stream_reserved( array $state, $request, array $session ) {
		if ( ( $state['sessions'][ $request ] ?? null ) !== $session ) {
			return self::vwv_package_error( 'stream_reservation' );
		}
		foreach ( $session['scopes'] as $key => $identity ) {
			$usage    = $state['usage']['scopes'][ $key ] ?? null;
			$reserved = $identity['bytes'] ?? $session['bytes'];
			if ( ! is_array( $usage ) || ( $usage['generation'] ?? null ) !== $identity['generation'] || ( $usage['started'] ?? null ) !== $identity['started'] || ! is_int( $usage['count'] ?? null ) || 1 > $usage['count'] || ! is_int( $usage['bytes'] ?? null ) || $usage['bytes'] < $reserved ) {
				return self::vwv_package_error( 'stream_generation' );
			}
		}
		foreach ( $session['passwords'] as $password ) {
			$usage = $state['usage']['passwords'][ $password['scope'] ][ $password['id'] ] ?? null;
			if ( ! is_array( $usage ) || ( $usage['generation'] ?? null ) !== $password['generation'] || ! is_int( $usage['uses'] ?? null ) || 1 > $usage['uses'] ) {
				return self::vwv_package_error( 'stream_password_generation' );
			}
			--$state['usage']['passwords'][ $password['scope'] ][ $password['id'] ]['uses'];
		}
		return $state;
	}

	/**
	 * Checks current native authority immediately before each physical write.
	 *
	 * @since 1.0.0
	 * @param int           $id Protected file.
	 * @param array         $file Verified byte descriptor.
	 * @param array         $context Original sealed context.
	 * @param array         $delivery Native transport facts.
	 * @param array         $range Original range.
	 * @param int           $actor Original native actor.
	 * @param SplFileObject $input Pinned acquired source.
	 * @param array         $observation Original native observations.
	 * @param array         $plan Original exact native plan.
	 * @param string        $request Original native reservation identifier.
	 * @param array|null    $session Actual committed session or HEAD.
	 * @param array         $batches Original genuine commerce contexts.
	 * @return true|WP_Error Current authority or stop condition.
	 */
	private static function vwv_stream_current( $id, array $file, array $context, array $delivery, array $range, $actor, SplFileObject $input, array $observation, array $plan, $request, ?array $session, array $batches ) {
		if ( get_current_user_id() !== $actor || wp_get_current_user() !== $observation['user'] || wp_get_session_token() !== $observation['session'] || self::vwv_stream_cookie() !== $observation['cookie'] ) {
			return self::vwv_package_error( 'stream_actor' );
		}
		foreach ( $batches as $batch ) {
			$refreshed = VWV_Commerce_Runtime::vwv_refresh_stream( $batch['files'], $batch['selectors'], $batch['context'] );
			if ( is_wp_error( $refreshed ) ) {
				return $refreshed;
			}
		}
		$state = VWV_Admission::vwv_read();
		$state = ! is_wp_error( $state ) && null !== $session ? self::vwv_stream_reserved( $state, $request, $session ) : $state;
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		if ( isset( $delivery['package'] ) ) {
			if ( ! is_callable( array( 'VWV_Packages', 'vwv_refresh_delivery' ) ) ) {
				return self::vwv_package_error( 'proof_refresh' );
			}
			$refreshed = VWV_Packages::vwv_refresh_delivery( $delivery['package'], $actor );
			if ( true !== $refreshed ) {
				return is_wp_error( $refreshed ) ? $refreshed : self::vwv_package_error( 'proof_refresh' );
			}
		}
		$current  = self::vwv_stream_plan( $state, $id, $actor, $context, $delivery, $range, $observation['targets'] );
		$identity = null === $observation['identity'] ? null : VWV_File_Runtime::vwv_identity( $id, $file['version'], $file['member'] ?? '' );
		$stat     = $input->fstat();
		foreach ( array( 'dev', 'ino', 'size', 'mtime', 'ctime' ) as $field ) {
			if ( ( $stat[ $field ] ?? null ) !== ( $observation['stat'][ $field ] ?? null ) ) {
				return self::vwv_package_error( 'stream_source' );
			}
		}
		if ( is_wp_error( $current ) || $current !== $plan || $identity !== $observation['identity'] || get_current_user_id() !== $actor || wp_get_current_user() !== $observation['user'] || wp_get_session_token() !== $observation['session'] || self::vwv_stream_cookie() !== $observation['cookie'] ) {
			return is_wp_error( $current ) ? $current : self::vwv_package_error( 'stream_changed' );
		}
		return true;
	}

	/**
	 * Observes canonical native slashed cookie bytes without granting authority.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Exact presence/bytes or invalid native input.
	 */
	private static function vwv_stream_cookie() {
		if ( ! defined( 'LOGGED_IN_COOKIE' ) ) {
			return array( false, null );
		}
		$name    = LOGGED_IN_COOKIE;
		$present = array_key_exists( $name, $_COOKIE );
		if ( ! $present ) {
			return array( false, null );
		}
		if ( ! is_string( $_COOKIE[ $name ] ) ) {
			return self::vwv_package_error( 'stream_cookie' );
		}
		$encoded = filter_var( wp_unslash( $_COOKIE[ $name ] ), FILTER_SANITIZE_ENCODED );
		$cookie  = wp_slash( rawurldecode( $encoded ) );
		if ( $_COOKIE[ $name ] !== $cookie ) {
			return self::vwv_package_error( 'stream_cookie' );
		}
		return array( true, $cookie );
	}

	/**
	 * Preserves uncertain changed sessions rather than refunding another row.
	 *
	 * @since 1.0.0
	 * @param string      $request Original server request identifier.
	 * @param array       $session Original committed session.
	 * @param int         $emitted Exact actual emitted bytes.
	 * @param object|null $binding Optional original plaintext callback identity.
	 * @return array|VWV_Admission|WP_Error Existing settlement or actual completion.
	 */
	private static function vwv_stream_settle( $request, array $session, $emitted, $binding = null ) {
		$state = VWV_Admission::vwv_read();
		$known = ! is_wp_error( $state ) && ( $state['sessions'][ $request ] ?? null ) === $session;
		return null === $binding ? VWV_Admission::vwv_finish( $request, $emitted, $known ) : VWV_Admission::vwv_finish(
			$request,
			$emitted,
			$known,
			array(
				'binding' => $binding,
				'session' => $session,
			)
		);
	}

	/**
	 * Emits a nondisclosing denied response and safe event.
	 *
	 * @since 1.0.0
	 * @param int      $id Requested resource ID.
	 * @param WP_Error $error Internal reason.
	 * @return void
	 */
	private static function vwv_deny( $id, $error ) {
		VWV_Store::vwv_event(
			array(
				'file'    => $id,
				'actor'   => get_current_user_id(),
				'outcome' => 'denied',
				'reason'  => $error->get_error_code(),
			)
		);
		status_header( 403 );
		nocache_headers();
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'Content-Type: text/plain; charset=UTF-8' );
		echo esc_html__( 'This protected file is unavailable or access was denied.', 'vaultweave' );
		exit;
	}

	/**
	 * Identifies actual native package callbacks and the reviewed source set.
	 *
	 * This is composition identity, never an HTTP denial certificate.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error Current transport generation or missing wiring.
	 */
	public static function vwv_package_generation() {
		if ( 0 !== has_action( 'template_redirect', array( __CLASS__, 'vwv_route' ) ) || ! is_callable( array( 'VWV_Packages', 'vwv_transport_generation' ) ) ) {
			return self::vwv_package_error( 'composition' );
		}
		$generation = VWV_Packages::vwv_transport_generation();
		if ( is_wp_error( $generation ) ) {
			return $generation;
		}
		$hashes = array( $generation );
		foreach ( array( __FILE__, VWV_FILE, 'class-vwv-packages.php', 'class-vwv-package-host.php', 'class-vwv-admission.php', 'class-vwv-storage-boundary.php', 'class-vwv-file-runtime.php', 'class-vwv-file-services.php' ) as $source ) {
			$path   = str_contains( $source, '/' ) || str_contains( $source, '\\' ) ? $source : VWV_PATH . 'includes/' . $source;
			$digest = is_file( $path ) && is_readable( $path ) ? hash_file( 'sha256', $path ) : false;
			if ( ! is_string( $digest ) || ! preg_match( '/^[a-f0-9]{64}$/D', $digest ) ) {
				return self::vwv_package_error( 'composition' );
			}
			$hashes[] = $digest;
		}
		return hash( 'sha256', wp_json_encode( $hashes ) );
	}

	/**
	 * Returns a nondisclosing failure without credentials or source details.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable internal reason.
	 * @param int    $status Optional HTTP status. Default403.
	 * @return WP_Error Safe unavailable or invalid request error.
	 */
	private static function vwv_package_error( $reason, $status = 403 ) {
		return new WP_Error( 'vwv_package_' . $reason, __( 'The private package is unavailable or its request is invalid.', 'vaultweave' ), array( 'status' => $status ) );
	}

	/**
	 * Resolves actual protected package metadata without inventing parent bytes.
	 *
	 * @since 1.0.0
	 * @param int   $id Exact resource ID.
	 * @param array $record Optional already read native record.
	 * @return array|false|WP_Error Definition, ordinary file, or malformed package.
	 */
	private static function vwv_package_record( $id, array $record = array() ) {
		if ( ! $record ) {
			$record = VWV_Store::vwv_record( $id );
		}
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		if ( isset( $record['integration'] ) && ! is_array( $record['integration'] ) ) {
			return self::vwv_package_error( 'definition' );
		}
		if ( ! array_key_exists( 'package', $record['integration'] ?? array() ) ) {
			return false;
		}
		if ( 'vwv_file' !== get_post_type( $id ) || 'private' !== get_post_status( $id ) || 'protected' !== ( $record['status'] ?? null ) || ! is_array( $record['integration']['package'] ) || ! is_callable( array( 'VWV_Packages', 'vwv_validate' ) ) ) {
			return self::vwv_package_error( 'definition' );
		}
		$definition = VWV_Packages::vwv_validate( $record['integration']['package'] );
		return is_wp_error( $definition ) ? self::vwv_package_error( 'definition' ) : $definition;
	}

	/**
	 * Fences package issuance against the actual issuer, session and definition.
	 *
	 * @since 1.0.0
	 * @param int    $id Parent resource ID.
	 * @param int    $actor Original actual issuer.
	 * @param string $session Original native session digest.
	 * @param array  $definition Exact original package definition.
	 * @param array  $state Exact Admission candidate.
	 * @param string $mode Validated grant mode.
	 * @return true|WP_Error Current issuer authority or conflict.
	 */
	private static function vwv_package_issuer( $id, $actor, $session, array $definition, array $state, $mode ) {
		$record  = VWV_Store::vwv_record( $id );
		$current = is_array( $record ) ? self::vwv_package_record( $id, $record ) : $record;
		$native  = wp_get_session_token();
		if ( $actor < 1 || get_current_user_id() !== $actor || ! is_string( $native ) || '' === $native || ! hash_equals( $session, hash_hmac( 'sha256', $native, wp_salt( 'nonce' ) ) ) || $current !== $definition || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || ( $record['owner'] ?? null ) !== $actor ) ) ) {
			return self::vwv_package_error( 'issuer_changed' );
		}
		if ( 'bearer' === $mode ) {
			$policy = VWV_Policy::vwv_validate( $state['policies'][ $id ] ?? VWV_Policy::vwv_defaults() );
			if ( is_wp_error( $policy ) || ! $policy['allow_bearer'] || $policy['login_required'] ) {
				return new WP_Error( 'vwv_package_bearer_configuration', __( 'Configure the package access rules before issuing a visitor link.', 'vaultweave' ) );
			}
		}
		return true;
	}

	/**
	 * Validates raw/subset selectors against current immutable entry identities.
	 *
	 * @since 1.0.0
	 * @param array $definition Current validated package definition.
	 * @param array $requested Native selector values, absent as null.
	 * @return array|WP_Error Canonically ordered selection and optional raw entry.
	 */
	private static function vwv_package_selection( array $definition, array $requested ) {
		foreach ( array( 'version', 'member', 'viewer' ) as $field ) {
			if ( null !== ( $requested[ $field ] ?? null ) ) {
				return self::vwv_package_error( 'selection', 400 );
			}
		}
		$entry   = $requested['entry'] ?? null;
		$entries = $requested['entries'] ?? null;
		if ( ( null !== $entry && null !== $entries ) || ( null !== $entry && ( ! is_string( $entry ) || ! preg_match( '/^[a-f0-9]{24}$/D', $entry ) ) ) || ( null !== $entries && ( ! is_string( $entries ) || '' === $entries || strlen( $entries ) > 2499 ) ) ) {
			return self::vwv_package_error( 'selection', 400 );
		}
		$selection = null !== $entry ? array( $entry ) : ( null !== $entries ? explode( ',', $entries ) : array() );
		if ( count( $selection ) > 100 || count( $selection ) !== count( array_unique( $selection, SORT_REGULAR ) ) ) {
			return self::vwv_package_error( 'selection', 400 );
		}
		foreach ( $selection as $selected ) {
			if ( ! preg_match( '/^[a-f0-9]{24}$/D', $selected ) ) {
				return self::vwv_package_error( 'selection', 400 );
			}
		}
		$canonical = array();
		$files     = array();
		foreach ( $definition['members'] as $member ) {
			if ( ! $selection || in_array( $member['id'], $selection, true ) ) {
				$canonical[] = $member['id'];
				$files[]     = $member['file'];
			}
		}
		if ( ! $canonical || ( $selection && count( $canonical ) !== count( $selection ) ) ) {
			return self::vwv_package_error( 'selection', 400 );
		}
		return array(
			'entry'     => $entry ?? '',
			'selection' => $canonical,
			'files'     => array_values( array_unique( $files ) ),
		);
	}

	/**
	 * Parses only bounded private TLS credentials, never incoming proof claims.
	 *
	 * @since 1.0.0
	 * @param string|null $header Native header after WordPress unslashing once.
	 * @param array       $files Exact parent and selected child IDs.
	 * @return array|WP_Error Typed credentials keyed by exact file.
	 */
	private static function vwv_package_credentials( $header, array $files ) {
		if ( null === $header ) {
			return array();
		}
		if ( ! is_ssl() || ! is_string( $header ) || '' === $header || strlen( $header ) > 65536 ) {
			return self::vwv_package_error( 'credentials', 400 );
		}
		try {
			$decoded = json_decode( $header, false, 8, JSON_THROW_ON_ERROR );
		} catch ( JsonException $exception ) {
			return self::vwv_package_error( 'credentials', 400 );
		}
		if ( ! $decoded instanceof stdClass || ! is_array( $decoded->files ?? null ) || count( $decoded->files ) > 101 ) {
			return self::vwv_package_error( 'credentials', 400 );
		}
		$value = get_object_vars( $decoded );
		foreach ( $value['files'] as $index => $row ) {
			if ( ! $row instanceof stdClass ) {
				return self::vwv_package_error( 'credentials', 400 );
			}
			$row = get_object_vars( $row );
			if ( isset( $row['passwords'] ) && is_array( $row['passwords'] ) ) {
				foreach ( $row['passwords'] as $key => $password ) {
					if ( ! $password instanceof stdClass ) {
						return self::vwv_package_error( 'credentials', 400 );
					}
					$row['passwords'][ $key ] = get_object_vars( $password );
				}
			}
			$value['files'][ $index ] = $row;
		}
		if ( ! is_array( $value ) || array_diff( array_keys( $value ), array( 'schema', 'files' ) ) || 1 !== ( $value['schema'] ?? null ) || ! is_array( $value['files'] ?? null ) || ! array_is_list( $value['files'] ) || count( $value['files'] ) > 101 ) {
			return self::vwv_package_error( 'credentials', 400 );
		}
		$credentials = array();
		foreach ( $value['files'] as $row ) {
			if ( ! is_array( $row ) || array_diff( array_keys( $row ), array( 'file', 'grant', 'token', 'passwords' ) ) || ! is_int( $row['file'] ?? null ) || ! in_array( $row['file'], $files, true ) || isset( $credentials[ $row['file'] ] ) || ( array_key_exists( 'grant', $row ) !== array_key_exists( 'token', $row ) ) ) {
				return self::vwv_package_error( 'credentials', 400 );
			}
			if ( array_key_exists( 'grant', $row ) && ( ! is_int( $row['grant'] ) || $row['grant'] < 1 || ! is_string( $row['token'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $row['token'] ) ) ) {
				return self::vwv_package_error( 'credentials', 400 );
			}
			$passwords = array_key_exists( 'passwords', $row ) ? $row['passwords'] : array();
			if ( ! is_array( $passwords ) || ! array_is_list( $passwords ) || count( $passwords ) > 16 ) {
				return self::vwv_package_error( 'credentials', 400 );
			}
			$scopes = array();
			foreach ( $passwords as $password ) {
				if ( ! is_array( $password ) || array_diff( array_keys( $password ), array( 'scope', 'password' ) ) || ! is_string( $password['scope'] ?? null ) || ! preg_match( '/^(?:global|(?:file|category|folder):[1-9][0-9]*)$/D', $password['scope'] ) || isset( $scopes[ $password['scope'] ] ) || ! is_string( $password['password'] ?? null ) || '' === $password['password'] || strlen( $password['password'] ) > 4096 ) {
					return self::vwv_package_error( 'credentials', 400 );
				}
				$scopes[ $password['scope'] ] = true;
			}
			$row['passwords']            = $passwords;
			$credentials[ $row['file'] ] = $row;
		}
		return $credentials;
	}

	/**
	 * Verifies a native token against the exact current file and actual actor.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission state.
	 * @param int    $file Exact protected resource.
	 * @param int    $actor Actual native actor.
	 * @param string $grant_id Canonical positive grant ID, or empty.
	 * @param string $token Exact incoming token, or empty.
	 * @return array|WP_Error Actual persisted grant, or no grant.
	 */
	private static function vwv_package_grant( array $state, $file, $actor, $grant_id, $token ) {
		if ( '' === $grant_id && '' === $token ) {
			return array();
		}
		$grant = $state['grants'][ $grant_id ] ?? null;
		if ( ! preg_match( '/^[1-9][0-9]*$/D', $grant_id ) || ! preg_match( '/^[a-f0-9]{64}$/D', $token ) || ! is_array( $grant ) || ( $grant['file'] ?? null ) !== $file || ! is_string( $grant['token_digest'] ?? null ) || ! hash_equals( $grant['token_digest'], hash( 'sha256', $token ) ) || false !== ( $grant['revoked'] ?? null ) || ! in_array( $grant['mode'] ?? null, array( 'recipient', 'bearer' ), true ) || ! is_int( $grant['user'] ?? null ) || ( 'recipient' === $grant['mode'] && ( $actor < 1 || $grant['user'] !== $actor ) ) || ( 'bearer' === $grant['mode'] && 0 !== $grant['user'] ) || ! is_int( $grant['expires'] ?? null ) || ( 0 === $grant['expires'] ? ! array_key_exists( 'paypal', $grant ) : time() >= $grant['expires'] ) || ! is_int( $grant['starts'] ?? null ) || time() < $grant['starts'] || ! is_int( $grant['max_uses'] ?? null ) || $grant['max_uses'] < 0 ) {
			return self::vwv_package_error( 'grant' );
		}
		if ( array_key_exists( 'paypal', $grant ) && ( ! is_callable( array( 'VWV_PayPal', 'vwv_payment_evidence' ) ) || VWV_PayPal::vwv_payment_evidence( $state, (int) $grant_id ) instanceof WP_Error ) ) {
			return self::vwv_package_error( 'grant' );
		}
		$uses = $state['usage']['scopes'][ 'link:' . $grant_id ]['count'] ?? 0;
		if ( ! is_int( $uses ) || $uses < 0 || ( $grant['max_uses'] && $uses >= $grant['max_uses'] ) ) {
			return self::vwv_package_error( 'grant' );
		}
		return $grant;
	}

	/**
	 * Derives independent current seals from verified native credentials only.
	 *
	 * @since 1.0.0
	 * @param int    $package_id Parent resource.
	 * @param array  $files Exact selected file IDs including parent.
	 * @param array  $credentials Parsed private per-file credentials.
	 * @param string $grant_id Native parent query grant ID, or empty.
	 * @param string $token Native parent query token, or empty.
	 * @return array|WP_Error Seals, actual parent grant and one-use constraint.
	 */
	private static function vwv_package_contexts( $package_id, array $files, array $credentials, $grant_id, $token ) {
		$actor    = get_current_user_id();
		$contexts = array();
		$grants   = array();
		$one_use  = false;
		if ( '' !== $grant_id || '' !== $token ) {
			if ( isset( $credentials[ $package_id ]['grant'] ) ) {
				return self::vwv_package_error( 'credentials', 400 );
			}
			$credentials[ $package_id ]['grant'] = $grant_id;
			$credentials[ $package_id ]['token'] = $token;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		foreach ( $files as $file ) {
			$row    = $credentials[ $file ] ?? array();
			$link   = isset( $row['grant'] ) ? (string) $row['grant'] : '';
			$secret = $row['token'] ?? '';
			$grant  = self::vwv_package_grant( $state, $file, $actor, $link, $secret );
			if ( is_wp_error( $grant ) ) {
				return self::vwv_package_error( 'access' );
			}
		}
		$prepared = is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ? VWV_Commerce_Runtime::vwv_prepare_consumer( $files ) : new WP_Error( 'vwv_purchase_unavailable', __( 'Current paid access preparation is unavailable.', 'vaultweave' ) );
		if ( is_wp_error( $prepared ) || get_current_user_id() !== $actor ) {
			return is_wp_error( $prepared ) ? $prepared : self::vwv_package_error( 'access' );
		}
		foreach ( $files as $file ) {
			$row    = $credentials[ $file ] ?? array();
			$link   = isset( $row['grant'] ) ? (string) $row['grant'] : '';
			$secret = $row['token'] ?? '';
			$state  = VWV_Admission::vwv_read();
			if ( is_wp_error( $state ) ) {
				return $state;
			}
			$grant = self::vwv_package_grant( $state, $file, $actor, $link, $secret );
			$gates = VWV_Access_UI::vwv_claims( $file, $actor, $link );
			if ( is_wp_error( $grant ) || is_wp_error( $gates ) ) {
				return self::vwv_package_error( 'access' );
			}
			$claims  = $grant ? array(
				'grant_id' => $link,
				'bearer'   => 'bearer' === $grant['mode'],
			) : array();
			$context = VWV_Policy::vwv_context( $file, $actor, array_merge( $claims, $gates ) );
			if ( is_wp_error( $context ) ) {
				return self::vwv_package_error( 'access' );
			}
			foreach ( $row['passwords'] ?? array() as $password ) {
				$context = VWV_Policy::vwv_verify_password( $file, $password['scope'], $password['password'], $actor, $context );
				if ( is_wp_error( $context ) ) {
					return self::vwv_package_error( 'access' );
				}
			}
			if ( get_current_user_id() !== $actor || true !== VWV_Policy::vwv_visible( $file, $actor ) || true !== VWV_Policy::vwv_check( $file, $actor, $context ) ) {
				return self::vwv_package_error( 'access' );
			}
			$contexts[ $file ] = $context;
			$grants[ $file ]   = $grant;
			$one_use           = $one_use || ( $grant && 1 === $grant['max_uses'] );
		}
		$package_id_link = $contexts[ $package_id ]['claims']['grant_id'];
		return array(
			'contexts' => $contexts,
			'grant_id' => $package_id_link,
			'grant'    => $grants[ $package_id ],
			'one_use'  => $one_use,
		);
	}

	/**
	 * Composes the native package scope and existing pinned byte lifetimes.
	 *
	 * @since 1.0.0
	 * @param int    $id Actual parent resource.
	 * @param array  $definition Current validated definition.
	 * @param string $method Validated get/head method.
	 * @param bool   $started Whether output has begun.
	 * @return true|WP_Error Pathless transport outcome.
	 */
	private static function vwv_package_route( $id, array $definition, $method, &$started ) {
		$generation = self::vwv_package_generation();
		if ( is_wp_error( $generation ) ) {
			return $generation;
		}
		$requested = array();
		foreach ( array( 'entry', 'entries', 'version', 'member', 'viewer' ) as $field ) {
			$requested[ $field ] = self::vwv_native_input( 'vwv_' . $field, FILTER_UNSAFE_RAW );
		}
		$selection = self::vwv_package_selection( $definition, $requested );
		if ( is_wp_error( $selection ) ) {
			return $selection;
		}
		$files = array_values( array_unique( array_merge( array( $id ), $selection['files'] ) ) );
		if ( isset( $_SERVER['HTTP_X_VAULTWEAVE_PACKAGE_ACCESS'] ) && ! is_string( $_SERVER['HTTP_X_VAULTWEAVE_PACKAGE_ACCESS'] ) ) {
			return self::vwv_package_error( 'credentials', 400 );
		}
		// Validate the exact once-unslashed value; password bytes must not be sanitized as text.
		$credentials = isset( $_SERVER['HTTP_X_VAULTWEAVE_PACKAGE_ACCESS'] ) ? filter_var(
			wp_unslash( $_SERVER['HTTP_X_VAULTWEAVE_PACKAGE_ACCESS'] ),
			FILTER_CALLBACK,
			array(
				'options' => static function ( $value ) use ( $files ) {
					return self::vwv_package_credentials( $value, $files );
				},
			)
		) : array();
		if ( is_wp_error( $credentials ) || ! is_array( $credentials ) ) {
			return self::vwv_package_error( 'credentials', 400 );
		}
		$link  = self::vwv_native_input( 'vwv_grant', FILTER_UNSAFE_RAW );
		$token = self::vwv_native_input( 'vwv_token', FILTER_UNSAFE_RAW );
		if ( ( null !== $link && ! is_string( $link ) ) || ( null !== $token && ! is_string( $token ) ) ) {
			return self::vwv_package_error( 'credentials', 400 );
		}
		$access = self::vwv_package_contexts( $id, $files, $credentials, $link ?? '', $token ?? '' );
		if ( is_wp_error( $access ) ) {
			return $access;
		}
		$actor = get_current_user_id();
		if ( 0 === $actor ) {
			$session = VWV_Package_Host::vwv_guest_session( $id );
			if ( is_wp_error( $session ) ) {
				return $session;
			}
		}
		$delivery = array(
			'method'   => $method,
			'grant_id' => $access['grant_id'],
			'grant'    => $access['grant'],
			'member'   => $selection['entry'],
			'viewer'   => false,
			'inline'   => '' !== $selection['entry'] && '1' === self::vwv_native_input( 'vwv_inline', FILTER_UNSAFE_RAW ),
			'one_use'  => $access['one_use'],
		);
		return VWV_Package_Host::vwv_with_request(
			$id,
			$selection['selection'],
			$access['contexts'],
			static function () use ( $id, $actor, $selection, $access, $delivery, &$started ) {
				$consume = static function ( array $bytes, array $proof ) use ( $id, $access, $delivery, &$started ) {
					$delivery['package'] = $proof;
					return self::vwv_stream( $id, $bytes, $access['contexts'][ $id ], $delivery, $started );
				};
				if ( '' !== $selection['entry'] ) {
					return VWV_Packages::vwv_with_member( $id, $selection['entry'], $actor, $consume );
				}
				$archive = VWV_Package_Host::vwv_archive( $id, $selection['selection'] );
				return is_wp_error( $archive ) ? $archive : VWV_Packages::vwv_with_delivery( $archive, $actor, $consume );
			}
		);
	}

	/**
	 * Logs one actual package response without a fictitious parent byte version.
	 *
	 * @since 1.0.0
	 * @param array $event Existing native response facts.
	 * @return int|false|WP_Error Actual native event result.
	 */
	private static function vwv_package_event( array $event ) {
		unset( $event['version'] );
		return VWV_Store::vwv_event( $event );
	}

	/**
	 * Emits a uniform package failure only after all byte lifetimes have closed.
	 *
	 * @since 1.0.0
	 * @param int      $id Actual requested parent.
	 * @param WP_Error $error Safe internal failure.
	 * @return void
	 */
	private static function vwv_package_fail( $id, $error ) {
		$data = $error->get_error_data();
		if ( ! is_array( $data ) || 400 !== ( $data['status'] ?? null ) ) {
			self::vwv_deny( $id, $error );
		}
		VWV_Store::vwv_event(
			array(
				'file'    => $id,
				'actor'   => get_current_user_id(),
				'outcome' => 'denied',
				'reason'  => $error->get_error_code(),
			)
		);
		status_header( 400 );
		nocache_headers();
		header( 'X-Content-Type-Options: nosniff' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'Content-Type: text/plain; charset=UTF-8' );
		echo esc_html__( 'This protected file is unavailable or access was denied.', 'vaultweave' );
		exit;
	}
	/**
	 * Stages one inactive grant under a genuine request-local Forms operation.
	 *
	 * @since 1.0.0
	 * @param int    $file Exact configured or newly published file.
	 * @param array  $constraints Server-derived delivery constraints.
	 * @param string $proof Request-local Runtime issue handle.
	 * @return array|WP_Error Grant ID and operation, never a token or URL.
	 */
	public static function vwv_issue_form( $file, array $constraints, $proof ) {
		$state = VWV_Admission::vwv_read();
		$live  = is_wp_error( $state ) ? $state : self::vwv_form_issue_current( $state, $file, $constraints, $proof );
		if ( is_wp_error( $live ) ) {
			return $live;
		}
		$found = self::vwv_form_existing( $state, $file, $live['receipt'] );
		if ( is_wp_error( $found ) ) {
			return $found;
		}
		if ( null !== $found ) {
			$valid = self::vwv_form_grant( $state, $live['receipt'], $found, true );
			return is_wp_error( $valid ) ? $valid : array(
				'grant'     => (int) $found,
				'operation' => $valid['forms']['operation'],
			);
		}
		if ( 'claimed' !== $live['receipt']['status'] ) {
			return self::vwv_form_error( 'uncertain' );
		}
		$operation = self::vwv_form_operation( $live['receipt'], $file );
		$posts     = get_posts(
			array(
				'post_type'   => 'vwv_link',
				'post_status' => array_values( get_post_stati() ),
				'name'        => 'vwv-form-' . $operation,
				'numberposts' => 2,
				'fields'      => 'ids',
			)
		);
		if ( ! is_array( $posts ) || $posts ) {
			return self::vwv_form_error( 'uncertain' );
		}
		return self::vwv_issue_execute( $file, $constraints, array(), array( 'proof' => $proof ) );
	}

	/**
	 * Validates the exact current operation without importing or granting bytes.
	 *
	 * @since 1.0.0
	 * @param array  $state Current Admission candidate.
	 * @param int    $file Exact file.
	 * @param array  $constraints Server-derived constraints.
	 * @param string $proof Opaque request-local handle.
	 * @param bool   $candidate Optional. Use only the strict prepared candidate API. Default false.
	 * @return array|WP_Error Actual current Forms operation.
	 */
	private static function vwv_form_issue_current( array $state, $file, array $constraints, $proof, $candidate = false ) {
		if ( ! is_bool( $candidate ) || ! is_int( $file ) || $file < 1 || ! is_callable( array( 'VWV_Forms_Runtime', $candidate ? 'vwv_operation_candidate' : 'vwv_operation_current' ) ) || ! is_callable( array( 'VWV_Vault', 'vwv_form_evidence' ) ) ) {
			return self::vwv_form_error( 'service' );
		}
		$live = $candidate ? VWV_Forms_Runtime::vwv_operation_candidate( $proof, 'issue', $state ) : VWV_Forms_Runtime::vwv_operation_current( $proof, 'issue', $state );
		if ( is_wp_error( $live ) || ! is_array( $live ) || ! is_array( $live['receipt'] ?? null ) || ! is_array( $live['mapping'] ?? null ) || ! is_array( $live['facts'] ?? null ) ) {
			return self::vwv_form_error( 'proof' );
		}
		$row     = $live['receipt'];
		$mapping = $live['mapping'];
		$mode    = $mapping['email']['enabled'] && 'bearer' === $mapping['email']['access'] ? 'bearer' : ( $row['user'] ? 'recipient' : 'bearer' );
		if ( count( $constraints ) !== 5 || array_diff( array_keys( $constraints ), array( 'mode', 'user', 'starts', 'expires', 'max_uses' ) ) || ( $constraints['mode'] ?? null ) !== $mode || ( $constraints['user'] ?? null ) !== $row['user'] || ( $constraints['starts'] ?? null ) !== 0 || ( $constraints['max_uses'] ?? null ) !== $mapping['email']['max_uses'] || ! is_int( $constraints['expires'] ?? null ) || $constraints['expires'] <= time() || $constraints['expires'] < $live['facts']['issued'] + $mapping['email']['expires_seconds'] || $constraints['expires'] > time() + $mapping['email']['expires_seconds'] || get_current_user_id() !== $row['user'] ) {
			return self::vwv_form_error( 'constraints' );
		}
		$proof_data = array(
			'phase'   => 'issue',
			'facts'   => $live['facts'],
			'sources' => array(),
		);
		if ( true !== VWV_Vault::vwv_form_evidence( $state, $row, $proof_data ) ) {
			return self::vwv_form_error( 'publication' );
		}
		$files = array_column( $row['targets'], 'file' );
		if ( $mapping['email']['enabled'] ) {
			$files = array_merge( $files, array_column( $live['facts']['outputs'], 'file' ) );
		}
		if ( ! in_array( $file, $files, true ) ) {
			return self::vwv_form_error( 'target' );
		}
		if ( 'bearer' === $mode && in_array( $file, array_column( $row['targets'], 'file' ), true ) ) {
			$leaf = VWV_Policy::vwv_validate( $state['policies'][ $file ] ?? array() );
			if ( is_wp_error( $leaf ) || true !== $leaf['allow_bearer'] || ( ! $row['user'] && $leaf['login_required'] ) ) {
				return self::vwv_form_error( 'bearer' );
			}
		}
		return $live;
	}

	/**
	 * Finds the sole existing operation without treating an ID as authority.
	 *
	 * @since 1.0.0
	 * @param array $state Current state.
	 * @param int   $file Exact file.
	 * @param array $row Actual receipt.
	 * @return string|null|WP_Error Existing canonical grant key or absence.
	 */
	private static function vwv_form_existing( array $state, $file, array $row ) {
		if ( ! is_array( $state['grants'] ?? null ) ) {
			return self::vwv_form_error( 'state' );
		}
		$operation = self::vwv_form_operation( $row, $file );
		$found     = null;
		foreach ( $state['grants'] as $id => $grant ) {
			$forms = is_array( $grant ) ? ( $grant['forms'] ?? null ) : null;
			if ( ! is_array( $forms ) || ( $forms['receipt'] ?? null ) !== $row['id'] || ( $forms['effect'] ?? null ) !== $row['effect']['id'] || ( $grant['file'] ?? null ) !== $file ) {
				continue;
			}
			if ( null !== $found || ( $forms['operation'] ?? null ) !== $operation || ( $forms['revision'] ?? null ) !== $row['revision'] ) {
				return self::vwv_form_error( 'collision' );
			}
			$found = (string) $id;
		}
		return $found;
	}

	/**
	 * Computes the one existing operation identity for a receipt and file.
	 *
	 * @since 1.0.0
	 * @param array $row Current receipt.
	 * @param int   $file Exact file.
	 * @return string Lowercase operation ID.
	 */
	private static function vwv_form_operation( array $row, $file ) {
		return substr( hash( 'sha256', 'forms-grant:' . $row['id'] . ':' . $row['effect']['id'] . ':' . $file ), 0, 32 );
	}

	/**
	 * Reads the validated current mapping without minting subject authority.
	 *
	 * @since 1.0.0
	 * @param array $state Candidate state.
	 * @param array $row Exact existing receipt.
	 * @return array|WP_Error Complete current mapping.
	 */
	private static function vwv_form_mapping( array $state, array $row ) {
		if ( ! self::vwv_form_hex( $row['id'] ?? null, 64 ) || ! self::vwv_form_hex( $row['revision'] ?? null, 32 ) || ! self::vwv_form_hex( $row['effect']['id'] ?? null, 32 ) || ! self::vwv_form_hex( $row['effect']['fingerprint'] ?? null, 64 ) || ! is_int( $row['user'] ?? null ) || $row['user'] < 0 || ! is_array( $row['targets'] ?? null ) || ! array_is_list( $row['targets'] ) || count( $row['targets'] ) > 100 || ! is_array( $row['effect']['items'] ?? null ) || ! array_is_list( $row['effect']['items'] ) || count( $row['effect']['items'] ) > 100 || ! is_string( $row['adapter'] ?? null ) || ! is_int( $row['form'] ?? null ) || ( $state['forms']['receipts'][ $row['id'] ] ?? null ) !== $row || true !== ( $state['forms']['enabled'][ $row['adapter'] ] ?? null ) || ! is_callable( array( 'VWV_Forms', 'vwv_validate_mapping' ) ) ) {
			return self::vwv_form_error( 'mapping' );
		}
		foreach ( $row['targets'] as $target ) {
			if ( ! is_array( $target ) || ! is_int( $target['file'] ?? null ) || $target['file'] < 1 || ! is_string( $target['required'] ?? null ) ) {
				return self::vwv_form_error( 'state' );
			}
		}
		foreach ( $row['effect']['items'] as $item ) {
			if ( ! is_array( $item ) || ! self::vwv_form_hex( $item['item'] ?? null, 64 ) || ! self::vwv_form_hex( $item['operation'] ?? null, 32 ) ) {
				return self::vwv_form_error( 'state' );
			}
		}
		$mapping = $state['forms']['mappings'][ $row['adapter'] ][ $row['form'] ] ?? null;
		if ( ! is_array( $mapping ) || ( $mapping['revision'] ?? null ) !== $row['revision'] ) {
			return self::vwv_form_error( 'revision' );
		}
		$valid = VWV_Forms::vwv_validate_mapping( $row['adapter'], $row['form'], array_diff_key( $mapping, array( 'revision' => true ) ) );
		return is_wp_error( $valid ) || true !== $valid['enabled'] ? self::vwv_form_error( 'mapping' ) : $valid;
	}

	/**
	 * Projects only the deliberate fresh-output leaf from already bound metadata.
	 *
	 * This is not publication, filesystem, byte, subject or readiness authority.
	 * Source independently validates native publication before using this value.
	 *
	 * @since 1.0.0
	 * @param array $state Candidate state.
	 * @param array $row Exact current receipt.
	 * @param int   $file Fresh native output.
	 * @return array|WP_Error Deterministic complete leaf.
	 */
	public static function vwv_form_output_policy( array $state, array $row, $file ) {
		$mapping = self::vwv_form_mapping( $state, $row );
		$record  = is_int( $file ) && $file > 0 ? VWV_Store::vwv_record( $file ) : self::vwv_form_error( 'file' );
		$marker  = is_array( $record ) ? ( $record['integration']['forms'] ?? null ) : null;
		if ( is_wp_error( $mapping ) || is_wp_error( $record ) || ! $mapping['email']['enabled'] || ! is_array( $marker ) || ( $marker['receipt'] ?? null ) !== $row['id'] || ( $marker['effect'] ?? null ) !== $row['effect']['id'] || ( $marker['revision'] ?? null ) !== $row['revision'] || ( $marker['fingerprint'] ?? null ) !== $row['effect']['fingerprint'] || $record['owner'] !== $mapping['upload_owner'] || in_array( $file, array_column( $row['targets'], 'file' ), true ) ) {
			return self::vwv_form_error( 'output_policy' );
		}
		$matches = 0;
		foreach ( $row['effect']['items'] as $item ) {
			if ( ( $marker['item'] ?? null ) === $item['item'] && ( $marker['operation'] ?? null ) === $item['operation'] && ( $marker['source_sha256'] ?? null ) === ( $item['source']['sha256'] ?? null ) && ( $marker['source_size'] ?? null ) === ( $item['source']['size'] ?? null ) ) {
				++$matches;
			}
		}
		if ( 1 !== $matches || ! is_int( $row['user'] ?? null ) || $row['user'] < 0 ) {
			return self::vwv_form_error( 'output_policy' );
		}
		$policy = VWV_Policy::vwv_defaults();
		if ( 'bearer' === $mapping['email']['access'] ) {
			$policy['allow_bearer']   = true;
			$policy['login_required'] = false;
		} elseif ( $row['user'] > 0 && get_userdata( $row['user'] ) ) {
			$policy['audience'] = 'selected';
			$policy['users']    = array_values( array_unique( array( $mapping['upload_owner'], $row['user'] ) ) );
			sort( $policy['users'], SORT_NUMERIC );
		} else {
			return self::vwv_form_error( 'recipient' );
		}
		return VWV_Policy::vwv_validate( $policy );
	}

	/**
	 * Validates a staged or active native Forms grant and its authenticated box.
	 *
	 * @since 1.0.0
	 * @param array  $state Current candidate.
	 * @param array  $row Exact receipt.
	 * @param string $id Canonical native grant ID.
	 * @param bool   $inactive Require the still-inactive preparation.
	 * @return array|WP_Error Exact grant after validation, without plaintext token.
	 */
	private static function vwv_form_grant( array $state, array $row, $id, $inactive ) {
		$grant   = is_string( $id ) && preg_match( '/^[1-9][0-9]{0,14}$/D', $id ) ? ( $state['grants'][ $id ] ?? null ) : null;
		$forms   = is_array( $grant ) ? ( $grant['forms'] ?? null ) : null;
		$mapping = self::vwv_form_mapping( $state, $row );
		if ( ! is_bool( $inactive ) || is_wp_error( $mapping ) || ! is_array( $forms ) || count( $forms ) !== 6 || array_diff( array_keys( $forms ), array( 'receipt', 'effect', 'revision', 'operation', 'fingerprint', 'secret' ) ) || ( $forms['receipt'] ?? null ) !== $row['id'] || ( $forms['effect'] ?? null ) !== $row['effect']['id'] || ( $forms['revision'] ?? null ) !== $row['revision'] || ! is_int( $grant['file'] ?? null ) || $grant['file'] < 1 || ( $grant['user'] ?? null ) !== $row['user'] || ( $grant['revoked'] ?? null ) !== $inactive || ( $forms['operation'] ?? null ) !== self::vwv_form_operation( $row, $grant['file'] ) || ! self::vwv_form_hex( $forms['fingerprint'] ?? null, 64 ) || ! self::vwv_form_hex( $grant['token_digest'] ?? null, 64 ) || ( $grant['password_id'] ?? null ) !== '' || ( $grant['starts'] ?? null ) !== 0 || ! is_int( $grant['expires'] ?? null ) || $grant['expires'] <= time() || ( $grant['max_uses'] ?? null ) !== $mapping['email']['max_uses'] || ! is_int( $grant['created'] ?? null ) || $grant['created'] > time() || $grant['expires'] < $grant['created'] + $mapping['email']['expires_seconds'] - 30 || $grant['expires'] > $grant['created'] + $mapping['email']['expires_seconds'] || isset( $grant['access'] ) ) {
			return self::vwv_form_error( 'grant' );
		}
		$mode = $mapping['email']['enabled'] && 'bearer' === $mapping['email']['access'] ? 'bearer' : ( $row['user'] ? 'recipient' : 'bearer' );
		if ( ( $grant['mode'] ?? null ) !== $mode || ( 'recipient' === $mode && ! get_userdata( $row['user'] ) ) || ( $grant['max_uses'] && ( $state['usage']['scopes'][ 'link:' . $id ]['count'] ?? 0 ) >= $grant['max_uses'] ) ) {
			return self::vwv_form_error( 'grant' );
		}
		$active            = $grant;
		$active['revoked'] = false;
		$stable            = array_intersect_key( $active, array_flip( array( 'file', 'user', 'mode', 'token_digest', 'revoked', 'starts', 'expires', 'max_uses', 'password_id' ) ) );
		if ( ! hash_equals( $forms['fingerprint'], hash( 'sha256', wp_json_encode( $stable ) ) ) ) {
			return self::vwv_form_error( 'fingerprint' );
		}
		$post                = get_post( (int) $id );
		$metadata            = get_post_meta( (int) $id, '_vwv_link', false );
		$prepared            = $grant;
		$prepared['revoked'] = true;
		if ( ! $post || 'vwv_link' !== $post->post_type || 'private' !== $post->post_status || (int) $post->post_author !== $row['user'] || 'vwv-form-' . $forms['operation'] !== $post->post_name || ! is_array( $metadata ) || count( $metadata ) !== 1 || $metadata[0] !== $prepared ) {
			return self::vwv_form_error( 'native_receipt' );
		}
		$binding = array(
			'receipt'   => $row['id'],
			'effect'    => $row['effect']['id'],
			'revision'  => $row['revision'],
			'operation' => $forms['operation'],
			'grant'     => (int) $id,
		);
		foreach ( array( 'file', 'user', 'mode', 'starts', 'expires', 'max_uses', 'password_id', 'token_digest' ) as $key ) {
			$binding[ $key ] = $grant[ $key ];
		}
		$box = $forms['secret'] ?? null;
		if ( ! is_string( $box ) || strlen( $box ) < 82 || strlen( $box ) > 2048 || strlen( $box ) % 2 || ! ctype_xdigit( $box ) || ! function_exists( 'sodium_crypto_secretbox_open' ) ) {
			return self::vwv_form_error( 'secret' );
		}
		$bytes = hex2bin( $box );
		$key   = hash_hmac( 'sha256', 'vaultweave-forms-link-receipt-v1', wp_salt( 'auth' ), true );
		try {
			$plain = sodium_crypto_secretbox_open( substr( $bytes, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), substr( $bytes, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), $key );
			$data  = is_string( $plain ) ? json_decode( $plain, true ) : null;
			if ( is_string( $plain ) ) {
				sodium_memzero( $plain );
			}
			$valid = is_array( $data ) && count( $data ) === 2 && self::vwv_form_hex( $data['token'] ?? null, 64 ) && is_string( $data['binding'] ?? null ) && hash_equals( hash( 'sha256', wp_json_encode( $binding ) ), $data['binding'] ) && hash_equals( $grant['token_digest'], hash( 'sha256', $data['token'] ) );
			if ( is_array( $data ) && is_string( $data['token'] ?? null ) ) {
				sodium_memzero( $data['token'] );
			}
		} catch ( Throwable $error ) {
			$valid = false;
		} finally {
			sodium_memzero( $key );
		}
		return $valid ? $grant : self::vwv_form_error( 'secret' );
	}

	/**
	 * Verifies native grant facts after Runtime validates its opaque handle.
	 *
	 * This validator mints no evidence, performs no effects and cannot activate.
	 *
	 * @since 1.0.0
	 * @param array $state Current candidate.
	 * @param array $row Exact receipt.
	 * @param array $proof Runtime-owned private evidence entry.
	 * @return true|WP_Error Exact activated link set at final completion.
	 */
	public static function vwv_form_evidence( array $state, array $row, array $proof ) {
		return self::vwv_form_link_evidence( $state, $row, $proof, false );
	}

	/**
	 * Validates the exact link set in one privately selected activation stage.
	 *
	 * The inactive branch is reachable only from the genuine completion-handle
	 * precondition. Public final evidence always requires active native grants.
	 *
	 * @since 1.0.0
	 * @param array $state Current candidate.
	 * @param array $row Exact receipt.
	 * @param array $proof Private completion facts or ordinary native evidence.
	 * @param bool  $inactive Whether the private preactivation stage is required.
	 * @return true|WP_Error Exact staged or activated link set.
	 */
	private static function vwv_form_link_evidence( array $state, array $row, array $proof, $inactive ) {
		$mapping = self::vwv_form_mapping( $state, $row );
		$facts   = $proof['facts'] ?? null;
		$phase   = $proof['phase'] ?? null;
		if ( is_wp_error( $mapping ) || ! is_array( $facts ) || ! in_array( $phase, array( 'reserve', 'issue', 'complete' ), true ) || ( $facts['schema'] ?? null ) !== 1 || ( $facts['receipt'] ?? null ) !== $row['id'] || ( $facts['effect'] ?? null ) !== $row['effect']['id'] || ( $facts['fingerprint'] ?? null ) !== $row['effect']['fingerprint'] || ! is_int( $facts['issued'] ?? null ) || ! is_int( $facts['expires'] ?? null ) || $facts['issued'] > time() || $facts['issued'] < time() - 30 || $facts['expires'] <= time() || $facts['expires'] > $facts['issued'] + 30 ) {
			return self::vwv_form_error( 'proof' );
		}
		if ( 'complete' !== $phase ) {
			return ! isset( $facts['grants'] ) ? true : self::vwv_form_error( 'proof' );
		}
		if ( ! is_array( $facts['grants'] ?? null ) || ! array_is_list( $facts['grants'] ) || count( $facts['grants'] ) > 200 || ! is_array( $facts['outputs'] ?? null ) || ! array_is_list( $facts['outputs'] ) || count( $facts['outputs'] ) > 100 || ! array_key_exists( 'job', $facts ) || null !== $facts['job'] ) {
			return self::vwv_form_error( 'proof' );
		}
		$expected = array();
		foreach ( $row['targets'] as $target ) {
			$expected[ $target['file'] . ':' . $target['required'] ] = true;
		}
		if ( $mapping['email']['enabled'] ) {
			foreach ( $facts['outputs'] as $output ) {
				if ( ! is_array( $output ) || ! is_int( $output['file'] ?? null ) ) {
					return self::vwv_form_error( 'publication' );
				}
				$expected[ $output['file'] . ':' ] = true;
			}
		}
		$files = array();
		foreach ( $facts['grants'] as $link ) {
			if ( ! is_array( $link ) || count( $link ) !== 3 || ! is_int( $link['file'] ?? null ) || ! is_string( $link['required'] ?? null ) || ! is_string( $link['grant'] ?? null ) || ! isset( $expected[ $link['file'] . ':' . $link['required'] ] ) ) {
				return self::vwv_form_error( 'grant' );
			}
			$grant = $state['grants'][ $link['grant'] ] ?? null;
			if ( ! is_array( $grant ) || ! is_bool( $grant['revoked'] ?? null ) ) {
				return self::vwv_form_error( 'grant' );
			}
			$valid = self::vwv_form_grant( $state, $row, $link['grant'], $inactive );
			if ( is_wp_error( $valid ) || $valid['file'] !== $link['file'] || ( isset( $files[ $link['file'] ] ) && $files[ $link['file'] ] !== $link['grant'] ) || self::vwv_form_existing( $state, $link['file'], $row ) !== $link['grant'] ) {
				return self::vwv_form_error( 'grant' );
			}
			$files[ $link['file'] ] = $link['grant'];
			unset( $expected[ $link['file'] . ':' . $link['required'] ] );
		}
		return $expected ? self::vwv_form_error( 'grant' ) : true;
	}

	/**
	 * Activates only the complete candidate consumed by the same outer CAS.
	 *
	 * @since 1.0.0
	 * @param array  $state Existing Admission candidate.
	 * @param string $receipt Exact receipt.
	 * @param string $claim Existing nonexpiring effect.
	 * @param string $proof Genuine Runtime completion handle.
	 * @return array|WP_Error Candidate only, without persistent side effects.
	 */
	public static function vwv_form_activation( array $state, $receipt, $claim, $proof ) {
		if ( ! is_callable( array( 'VWV_Forms', 'vwv_runtime_candidate' ) ) || ! is_callable( array( 'VWV_Forms_Runtime', 'vwv_operation_candidate' ) ) || ! is_callable( array( 'VWV_Vault', 'vwv_form_evidence' ) ) ) {
			return self::vwv_form_error( 'service' );
		}
		$live = VWV_Forms::vwv_runtime_candidate( $state, $receipt, $claim, 'effect' );
		if ( is_wp_error( $live ) ) {
			return $live;
		}
		$row       = $live['receipt'];
		$operation = VWV_Forms_Runtime::vwv_operation_candidate( $proof, 'complete', $state );
		if ( is_wp_error( $operation ) || ! is_array( $operation ) || ( $operation['receipt'] ?? null ) !== $row || ( $operation['mapping'] ?? null ) !== $live['mapping'] || ! is_array( $operation['facts'] ?? null ) ) {
			return self::vwv_form_error( 'proof' );
		}
		$facts  = $operation['facts'];
		$source = VWV_Vault::vwv_form_evidence(
			$state,
			$row,
			array(
				'phase'   => 'issue',
				'facts'   => $facts,
				'sources' => array(),
			)
		);
		if ( true !== $source ) {
			return is_wp_error( $source ) ? $source : self::vwv_form_error( 'publication' );
		}
		$staged = self::vwv_form_link_evidence(
			$state,
			$row,
			array(
				'phase' => 'complete',
				'facts' => $facts,
			),
			true
		);
		if ( true !== $staged ) {
			return $staged;
		}
		foreach ( $facts['outputs'] as $output ) {
			if ( ! $live['mapping']['email']['enabled'] ) {
				continue;
			}
			$file   = $output['file'];
			$policy = self::vwv_form_output_policy( $state, $row, $file );
			if ( is_wp_error( $policy ) || ( $state['policies'][ $file ] ?? null ) !== VWV_Policy::vwv_defaults() ) {
				return self::vwv_form_error( 'output_policy' );
			}
			$state['policies'][ $file ] = $policy;
		}
		foreach ( $facts['grants'] as $link ) {
			$state['grants'][ $link['grant'] ]['revoked'] = false;
		}
		return $state;
	}

	/**
	 * Verifies completed Forms binding only after actual token authentication.
	 *
	 * @since 1.0.0
	 * @param array  $state Fresh native candidate.
	 * @param int    $file Exact file.
	 * @param int    $user Actual current subject.
	 * @param string $id Canonical native grant ID.
	 * @param string $token Actual private token, checked independently again.
	 * @return true|WP_Error Token-authenticated completed Forms evidence only.
	 */
	public static function vwv_form_subject( array $state, $file, $user, $id, $token ) {
		$grant = is_string( $id ) && preg_match( '/^[1-9][0-9]{0,14}$/D', $id ) ? ( $state['grants'][ $id ] ?? null ) : null;
		if ( ! is_int( $file ) || ! is_int( $user ) || get_current_user_id() !== $user || ! is_array( $grant ) || ( $grant['file'] ?? null ) !== $file || ! self::vwv_form_hex( $token, 64 ) || ! self::vwv_form_hex( $grant['token_digest'] ?? null, 64 ) || ! hash_equals( $grant['token_digest'], hash( 'sha256', $token ) ) ) {
			return self::vwv_form_error( 'subject' );
		}
		if ( ! array_key_exists( 'forms', $grant ) ) {
			return self::vwv_form_error( 'subject' );
		}
		$forms = $grant['forms'];
		$row   = is_array( $forms ) && self::vwv_form_hex( $forms['receipt'] ?? null, 64 ) ? ( $state['forms']['receipts'][ $forms['receipt'] ] ?? null ) : null;
		if ( ! is_array( $row ) || ! is_callable( array( 'VWV_Forms', 'vwv_native_proof' ) ) || ( $row['user'] ?? null ) !== $user || 'complete' !== ( $row['status'] ?? null ) || 'complete' !== ( $row['effect']['phase'] ?? null ) || is_wp_error( self::vwv_form_grant( $state, $row, $id, false ) ) ) {
			return self::vwv_form_error( 'subject' );
		}
		foreach ( $row['effect']['links'] as $link ) {
			if ( $link['file'] === $file && $link['grant'] === $id ) {
				if ( '' === $link['required'] ) {
					$policy = self::vwv_form_output_policy( $state, $row, $file );
					if ( is_wp_error( $policy ) || ( $state['policies'][ $file ] ?? null ) !== $policy ) {
						return self::vwv_form_error( 'output_policy' );
					}
				}
				$native = array(
					'email'  => '',
					'native' => array(
						'receipt'           => $row['id'],
						'effect'            => $row['effect']['id'],
						'revision'          => $row['revision'],
						'grant_fingerprint' => $forms['fingerprint'],
					),
				);
				return true === VWV_Forms::vwv_native_proof( $state, $native, $file, $user, $link['required'], $id ) ? true : self::vwv_form_error( 'subject' );
			}
		}
		return self::vwv_form_error( 'subject' );
	}

	/**
	 * Checks one fixed lowercase hexadecimal identifier.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate identifier.
	 * @param int   $length Exact byte length.
	 * @return bool Whether the value is canonical.
	 */
	private static function vwv_form_hex( $value, $length ) {
		return is_string( $value ) && strlen( $value ) === $length && 1 === preg_match( '/^[a-f0-9]+$/D', $value );
	}

	/**
	 * Produces an actionable Forms grant boundary error without secrets.
	 *
	 * @since 1.0.0
	 * @param string $code Fixed internal failure code.
	 * @return WP_Error Safe explicit error.
	 */
	private static function vwv_form_error( $code ) {
		return new WP_Error( 'vwv_form_grant_' . $code, __( 'The current native form grant evidence is unavailable or changed. Preserve the operation for review.', 'vaultweave' ) );
	}
	/**
	 * Reads original query inputs or the exact synchronous private POST entry.
	 *
	 * @since 1.0.0
	 * @param string $name Original native input name.
	 * @param int    $filter Original native filter.
	 * @return mixed Original filtered query value or trusted validated POST value.
	 */
	private static function vwv_native_input( $name, $filter ) {
		if ( null === self::$vwv_private_entry ) {
			return filter_input( INPUT_GET, $name, $filter );
		}
		$value = self::$vwv_private_entry[ $name ] ?? null;
		return null === $value ? null : filter_var( $value, $filter );
	}

	/**
	 * Verifies actual completed publication and current recipient access.
	 *
	 * The token is checked only in memory. Preparation and native metadata reads
	 * happen outside Admission candidates; the ordinary route checks again.
	 *
	 * @since 1.0.0
	 * @param int    $file Exact purchased resource.
	 * @param int    $link Exact native private grant.
	 * @param string $token Decrypted private token, never a query value here.
	 * @return array|WP_Error Current grant, receipt and sealed original context.
	 */
	public static function vwv_payment_entry( int $file, int $link, string $token ) {
		$subject = VWV_Commerce_Runtime::vwv_subject();
		$state   = VWV_Admission::vwv_read();
		if ( ! is_ssl() || is_wp_error( $subject ) || is_wp_error( $state ) || $file < 1 || $link < 1 ) {
			return self::vwv_payment_error( 'entry' );
		}
		$grant = self::vwv_package_grant( $state, $file, $subject['user'], (string) $link, $token );
		$proof = VWV_PayPal::vwv_payment_evidence( $state, $link );
		if ( is_wp_error( $grant ) || is_wp_error( $proof ) || 'recipient' !== $grant['mode'] || $proof['user'] !== $subject['user'] ) {
			return self::vwv_payment_error( 'entry' );
		}
		$prepared = VWV_Commerce_Runtime::vwv_prepare_consumer( array( $file ) );
		$state    = VWV_Admission::vwv_read();
		if ( is_wp_error( $prepared ) || is_wp_error( $state ) || VWV_Commerce_Runtime::vwv_subject() !== $subject ) {
			return self::vwv_payment_error( 'entry' );
		}
		$grant = self::vwv_package_grant( $state, $file, $subject['user'], (string) $link, $token );
		$proof = VWV_PayPal::vwv_payment_evidence( $state, $link );
		if ( is_wp_error( $grant ) || is_wp_error( $proof ) ) {
			return self::vwv_payment_error( 'entry' );
		}
		$row    = $state['paypal']['receipts'][ $proof['receipt'] ];
		$post   = get_post( $link );
		$marker = get_post_meta( $link, '_vwv_paypal_publication', true );
		$exact  = array(
			'schema'          => 1,
			'receipt'         => $proof['receipt'],
			'operation'       => $proof['operation'],
			'file'            => $file,
			'user'            => $subject['user'],
			'offer_revision'  => $proof['offer_revision'],
			'config_revision' => $proof['config_revision'],
			'grant'           => $link,
			'fingerprint'     => $proof['fingerprint'],
			'secret'          => $row['delivery']['secret'],
		);
		if ( $row['revoked'] || 'paid' !== $row['status'] || $row['session'] !== $subject['session'] || ! $post instanceof WP_Post || (int) $post->ID !== $link || 'vwv_link' !== $post->post_type || 'private' !== $post->post_status || 'vwv-paypal-' . $proof['operation'] !== $post->post_name || ! ctype_digit( (string) $post->post_author ) || $marker !== $exact || get_post_meta( $link, '_vwv_link', true ) !== $grant ) {
			return self::vwv_payment_error( 'publication' );
		}
		$gates = VWV_Access_UI::vwv_claims( $file, $subject['user'], (string) $link );
		if ( is_wp_error( $gates ) ) {
			return $gates;
		}
		$context = VWV_Policy::vwv_context(
			$file,
			$subject['user'],
			array_merge(
				array(
					'grant_id' => (string) $link,
					'bearer'   => false,
				),
				$gates
			)
		);
		$allowed = is_wp_error( $context ) ? $context : VWV_Policy::vwv_check( $file, $subject['user'], $context );
		if ( true !== $allowed || VWV_Commerce_Runtime::vwv_subject() !== $subject ) {
			return is_wp_error( $allowed ) ? $allowed : self::vwv_payment_error( 'entry' );
		}
		return array(
			'grant'   => $grant,
			'receipt' => $row,
			'context' => $context,
		);
	}

	/**
	 * Validates a native POST without starting delivery or exposing its secret.
	 *
	 * @since 1.0.0
	 * @param array $input Once-unslashed native form values.
	 * @return array|WP_Error Exact private route projection, never permission.
	 */
	public static function vwv_payment_request( array $input ) {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( 'post' !== $method || ! is_ssl() || array_keys( $input ) !== array( 'file', 'grant', 'token', 'nonce' ) ) {
			return self::vwv_payment_error( 'request' );
		}
		foreach ( $input as $value ) {
			if ( ! is_string( $value ) ) {
				return self::vwv_payment_error( 'request' );
			}
		}
		$file = filter_var( $input['file'], FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => 1 ) ) );
		$link = filter_var( $input['grant'], FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => 1 ) ) );
		if ( false === $file || false === $link || (string) $file !== $input['file'] || (string) $link !== $input['grant'] || ! preg_match( '/^[a-f0-9]{64}$/D', $input['token'] ) || ! wp_verify_nonce( $input['nonce'], 'vwv_private_download:' . $file . ':' . $link ) ) {
			return self::vwv_payment_error( 'request' );
		}
		$entry = self::vwv_payment_entry( $file, $link, $input['token'] );
		return is_wp_error( $entry ) ? $entry : array(
			'vwv_download' => $input['file'],
			'vwv_grant'    => $input['grant'],
			'vwv_token'    => $input['token'],
		);
	}

	/**
	 * Runs the existing controlled route from an authenticated private form.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_private_download() {
		nocache_headers();
		header( 'Cache-Control: private, no-store, max-age=0' );
		header( 'Referrer-Policy: no-referrer' );
		header( 'X-Robots-Tag: noindex, nofollow' );
		$input = array();
		foreach ( array( 'file', 'grant', 'token', 'nonce' ) as $field ) {
			$input[ $field ] = filter_input( INPUT_POST, $field, FILTER_UNSAFE_RAW );
		}
		$entry = null === self::$vwv_private_entry ? self::vwv_payment_request( $input ) : self::vwv_payment_error( 'nested' );
		if ( is_wp_error( $entry ) ) {
			self::vwv_deny( 0, $entry );
		}
		self::$vwv_private_entry = $entry;
		try {
			self::vwv_route();
		} finally {
			self::$vwv_private_entry = null;
		}
	}
}
