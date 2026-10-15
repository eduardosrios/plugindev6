<?php
/**
 * Fixed-endpoint PayPal payment verification for protected-file access.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Keeps immutable payment receipts separate from grant and quota admission.
 *
 * @since 1.0.0
 */
final class VWV_PayPal {

	/**
	 * Main-owned private credential resolver.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_credentials = null;

	/**
	 * Main-owned verified subject/session resolver, including anonymous sessions.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_context = null;

	/**
	 * Idempotent main grant/revocation bridge, invoked outside CAS.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_bridge = null;

	/**
	 * Request-local access token cache; never persisted or returned.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_tokens = array();

	/**
	 * Request-local verified proof registry; cannot survive another PHP request.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static $vwv_proofs = array();

	/**
	 * Supplies safe defaults and actual configuration-required controls.
	 *
	 * @since 1.0.0
	 * @return array Typed configuration defaults; credentials are main-owned.
	 */
	public static function vwv_controls() {
		return array(
			'enabled'              => false,
			'environment'          => 'sandbox',
			'merchant'             => '',
			'webhook'              => '',
			'credentials_required' => true,
		);
	}

	/**
	 * Injects the main private credential resolver at trusted bootstrap only.
	 *
	 * @since 1.0.0
	 * @param callable $resolver Receives environment, returns client_id/secret or WP_Error.
	 */
	public static function vwv_set_credentials( callable $resolver ) {
		self::$vwv_credentials = $resolver;
		self::$vwv_tokens      = array();
	}

	/**
	 * Injects a verified main session resolver; never accept a browser callback.
	 *
	 * @since 1.0.0
	 * @param callable $resolver Returns actual user integer and server session digest.
	 */
	public static function vwv_set_context( callable $resolver ) {
		self::$vwv_context = $resolver;
	}

	/**
	 * Injects an idempotent trusted grant/revoke bridge outside admission CAS.
	 *
	 * @since 1.0.0
	 * @param callable $bridge Receives immutable internal receipt; true or WP_Error.
	 */
	public static function vwv_set_bridge( callable $bridge ) {
		self::$vwv_bridge = $bridge;
	}

	/**
	 * Reads disabled defaults and rejects malformed existing private state.
	 *
	 * @since 1.0.0
	 * @param array $state Admission candidate.
	 * @return array|WP_Error Namespace or invalid state.
	 */
	private static function vwv_namespace( array $state ) {
		$data = array_key_exists( 'paypal', $state ) ? $state['paypal'] : array(
			'enabled'     => false,
			'environment' => 'sandbox',
			'merchant'    => '',
			'webhook'     => '',
			'revision'    => '',
			'offers'      => array(),
			'receipts'    => array(),
			'events'      => array(),
			'captures'    => array(),
		);
		if ( ! is_array( $data ) || array_diff( array_keys( $data ), array( 'enabled', 'environment', 'merchant', 'webhook', 'revision', 'offers', 'receipts', 'events', 'captures' ) ) || ! is_bool( $data['enabled'] ?? null ) || ! in_array( $data['environment'] ?? null, array( 'sandbox', 'live' ), true ) || ! is_string( $data['merchant'] ?? null ) || ! is_string( $data['webhook'] ?? null ) || ! is_string( $data['revision'] ?? null ) ) {
			return self::vwv_error( 'state' );
		}
		foreach ( array( 'offers', 'receipts', 'events', 'captures' ) as $key ) {
			if ( ! is_array( $data[ $key ] ?? null ) ) {
				return self::vwv_error( 'state' );
			}
		}
		return $data;
	}

	/**
	 * Configures fixed official environment and intended merchant/webhook IDs.
	 *
	 * Configuration revisions invalidate pending proofs. Credentials remain in
	 * the main private resolver and are never written to payment receipts.
	 *
	 * @since 1.0.0
	 * @param array $settings Exact enabled/environment/merchant/webhook values.
	 * @return array|WP_Error Saved admission state or configuration denial.
	 */
	public static function vwv_configure( array $settings ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) || array_diff( array_keys( $settings ), array( 'enabled', 'environment', 'merchant', 'webhook' ) ) || ! is_bool( $settings['enabled'] ?? null ) || ! in_array( $settings['environment'] ?? null, array( 'sandbox', 'live' ), true ) || ! self::vwv_provider_id( $settings['merchant'] ?? null ) || ! self::vwv_provider_id( $settings['webhook'] ?? null ) ) {
			return self::vwv_error( 'configuration' );
		}
		$revision = bin2hex( random_bytes( 16 ) );
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $settings, $revision ) {
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) ) {
					return $data;
				}
				$state['paypal'] = array_merge( $data, $settings, array( 'revision' => $revision ) );
				return $state;
			}
		);
	}

	/**
	 * Switches the adapter independently, preserving all configuration/receipts.
	 *
	 * @since 1.0.0
	 * @param bool $enabled Explicit administrator-selected value.
	 * @return array|WP_Error Updated state or authorization failure.
	 */
	public static function vwv_enable( $enabled ) {
		if ( ! is_bool( $enabled ) || ! current_user_can( 'manage_vwv' ) || ! current_user_can( 'manage_options' ) ) {
			return self::vwv_error( 'permission' );
		}
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $enabled ) {
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) ) {
					return $data;
				}
				$data['enabled'] = $enabled;
				$state['paypal'] = $data;
				return $state;
			}
		);
	}

	/**
	 * Validates fixed server offer data using decimal strings, never floats.
	 *
	 * @since 1.0.0
	 * @param array $offer Currency/value/item and optional expiration/count/refund choice.
	 * @return array|WP_Error Normalized immutable offer or invalid values.
	 */
	public static function vwv_validate_offer( array $offer ) {
		if ( array_diff( array_keys( $offer ), array( 'currency', 'value', 'item', 'expires_after', 'count', 'revoke_refund' ) ) ) {
			return self::vwv_error( 'offer' );
		}
		$offer = array_merge(
			array(
				'expires_after' => 0,
				'count'         => 0,
				'revoke_refund' => true,
			),
			$offer
		);
		if ( ! is_string( $offer['item'] ?? null ) || 1 !== preg_match( '/^[a-zA-Z0-9_-]{1,64}$/D', $offer['item'] ) || ! is_string( $offer['currency'] ?? null ) || ! self::vwv_money( $offer['value'] ?? null, $offer['currency'] ) || ! is_bool( $offer['revoke_refund'] ) ) {
			return self::vwv_error( 'offer' );
		}
		foreach ( array( 'expires_after', 'count' ) as $key ) {
			if ( ! is_int( $offer[ $key ] ) || 0 > $offer[ $key ] || 315360000 < $offer[ $key ] ) {
				return self::vwv_error( 'offer' );
			}
		}
		return $offer;
	}

	/**
	 * Assigns a server-priced offer to an actual owned protected file.
	 *
	 * @since 1.0.0
	 * @param int   $file Positive file ID.
	 * @param array $offer Typed fixed intended payment.
	 * @return array|WP_Error Saved state or ownership/offer error.
	 */
	public static function vwv_offer( $file, array $offer ) {
		$offer  = self::vwv_validate_offer( $offer );
		$record = is_int( $file ) && 0 < $file ? VWV_Store::vwv_record( $file ) : self::vwv_error( 'file' );
		if ( is_wp_error( $offer ) || is_wp_error( $record ) ) {
			return is_wp_error( $offer ) ? $offer : $record;
		}
		if ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || get_current_user_id() !== $record['owner'] ) ) {
			return self::vwv_error( 'permission' );
		}
		$revision = bin2hex( random_bytes( 16 ) );
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $offer, $revision ) {
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) ) {
					return $data;
				}
				$data['offers'][ $file ] = array(
					'offer'    => $offer,
					'revision' => $revision,
				);
				$state['paypal']         = $data;
				return $state;
			}
		);
	}

	/**
	 * Reports setup state with no remote call or private credential disclosure.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe status and configuration-required warning.
	 */
	public static function vwv_status() {
		$state = VWV_Admission::vwv_read();
		$data  = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( is_wp_error( $data ) ) {
			return $data;
		}
		$ready = $data['enabled'] && self::vwv_provider_id( $data['merchant'] ) && self::vwv_provider_id( $data['webhook'] ) && ! is_wp_error( self::vwv_credentials( $data['environment'] ) ) && $data['offers'];
		return array(
			'status'        => ! $data['enabled'] ? 'disabled' : ( $ready ? 'ready' : 'configuration_required' ),
			'provider'      => 22,
			'live_verified' => false,
		);
	}

	/**
	 * Resolves actual server identity without accepting request identity claims.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Verified user/session pair or unavailable context.
	 */
	private static function vwv_subject() {
		$user = get_current_user_id();
		if ( is_callable( self::$vwv_context ) ) {
			$subject = call_user_func( self::$vwv_context );
		} else {
			$token   = wp_get_session_token();
			$subject = array(
				'user'    => $user,
				'session' => 0 < $user && is_string( $token ) && '' !== $token ? hash( 'sha256', $token ) : '',
			);
		}
		if ( ! is_array( $subject ) || ! is_int( $subject['user'] ?? null ) || $user !== $subject['user'] || ! self::vwv_digest( $subject['session'] ?? null ) ) {
			return self::vwv_error( 'subject' );
		}
		return $subject;
	}

	/**
	 * Creates or safely retries one subject-bound immutable purchase operation.
	 *
	 * @since 1.0.0
	 * @param int    $file Protected file selected from server configuration.
	 * @param string $request_id Caller retry identifier, exactly 64 lowercase hex.
	 * @return array|WP_Error Safe local/provider order IDs or retryable failure.
	 */
	public static function vwv_create( $file, $request_id ) {
		$subject = self::vwv_subject();
		if ( is_wp_error( $subject ) || ! is_int( $file ) || 1 > $file || ! self::vwv_digest( $request_id ) ) {
			return is_wp_error( $subject ) ? $subject : self::vwv_error( 'request' );
		}
		$id    = hash( 'sha256', $subject['user'] . ':' . $subject['session'] . ':' . $file . ':' . $request_id );
		$saved = VWV_Admission::vwv_change(
			static function ( $state ) use ( $file, $subject, $id ) {
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) ) {
					return $data;
				}
				$offer = $data['offers'][ $file ] ?? null;
				if ( ! $data['enabled'] || ! self::vwv_provider_id( $data['merchant'] ) || ! self::vwv_provider_id( $data['webhook'] ) || ! is_array( $offer ) || ! is_array( $offer['offer'] ?? null ) || is_wp_error( self::vwv_validate_offer( $offer['offer'] ) ) || ! is_string( $offer['revision'] ?? null ) ) {
					return self::vwv_error( 'configuration' );
				}
				if ( isset( $data['receipts'][ $id ] ) ) {
					return $state;
				}
				if ( 10000 <= count( $data['receipts'] ) ) {
					return self::vwv_error( 'capacity' );
				}
				$data['receipts'][ $id ] = array(
					'id'              => $id,
					'file'            => $file,
					'user'            => $subject['user'],
					'session'         => $subject['session'],
					'offer'           => $offer['offer'],
					'offer_revision'  => $offer['revision'],
					'config_revision' => $data['revision'],
					'order'           => '',
					'capture'         => '',
					'create_key'      => $id . '-create',
					'capture_key'     => $id . '-capture',
					'created'         => time(),
					'paid'            => 0,
					'verified'        => 0,
					'status'          => 'creating',
					'revoked'         => false,
					'fulfilled'       => '',
					'failure'         => '',
				);
				$state['paypal']         = $data;
				return $state;
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$row  = $saved['paypal']['receipts'][ $id ];
		$data = $saved['paypal'];
		if ( ! self::vwv_current( $data, $row ) || ! self::vwv_owned( $row, $subject ) ) {
			return self::vwv_error( 'stale' );
		}
		if ( '' !== $row['order'] ) {
			return array(
				'receipt' => $id,
				'order'   => $row['order'],
				'status'  => $row['status'],
			);
		}
		// Provider idempotency retention is finite: never recreate an unknown old charge.
		if ( time() - $row['created'] >= 18000 ) {
			return self::vwv_error( 'unknown_create' );
		}
		$money    = array(
			'currency_code' => $row['offer']['currency'],
			'value'         => $row['offer']['value'],
		);
		$body     = array(
			'intent'         => 'CAPTURE',
			'purchase_units' => array(
				array(
					'reference_id' => $id,
					'custom_id'    => $id,
					'payee'        => array( 'merchant_id' => $data['merchant'] ),
					'amount'       => array_merge( $money, array( 'breakdown' => array( 'item_total' => $money ) ) ),
					'items'        => array(
						array(
							'name'        => $row['offer']['item'],
							'sku'         => $row['offer']['item'],
							'quantity'    => '1',
							'category'    => 'DIGITAL_GOODS',
							'unit_amount' => $money,
						),
					),
				),
			),
			'payment_source' => array(
				'paypal' => array(
					'experience_context' => array(
						'shipping_preference' => 'NO_SHIPPING',
						'user_action'         => 'PAY_NOW',
					),
				),
			),
		);
		$response = self::vwv_http( $data, 'POST', '/v2/checkout/orders', $body, $row['create_key'] );
		if ( is_wp_error( $response ) || ! self::vwv_provider_id( $response['id'] ?? null ) ) {
			return is_wp_error( $response ) ? $response : self::vwv_error( 'response' );
		}
		$saved = self::vwv_update(
			$id,
			$row,
			array(
				'order'  => $response['id'],
				'status' => 'created',
			)
		);
		return is_wp_error( $saved ) ? $saved : array(
			'receipt' => $id,
			'order'   => $response['id'],
			'status'  => 'created',
		);
	}

	/**
	 * Captures only the stored intended approved order, retaining one retry key.
	 *
	 * @since 1.0.0
	 * @param string $id Internal receipt digest.
	 * @return array|WP_Error Current verified result or pending/retry failure.
	 */
	public static function vwv_capture( $id ) {
		$loaded = self::vwv_load( $id, true );
		if ( is_wp_error( $loaded ) ) {
			return $loaded;
		}
		list( $data, $row ) = $loaded;
		if ( $row['revoked'] ) {
			return self::vwv_error( 'revoked' );
		}
		$current = self::vwv_http( $data, 'GET', '/v2/checkout/orders/' . $row['order'] );
		if ( is_wp_error( $current ) ) {
			return $current;
		}
		if ( 'APPROVED' !== ( $current['status'] ?? null ) ) {
			return self::vwv_reconcile( $id );
		}
		if ( ! self::vwv_order_matches( $current, $row, $data ) || time() - $row['created'] >= 18000 ) {
			return self::vwv_error( 'capture_binding' );
		}
		// Same key/body on uncertainty; a GET reconciliation always precedes a retry.
		$marked = self::vwv_update( $id, $row, array( 'status' => 'capturing' ) );
		if ( is_wp_error( $marked ) ) {
			return $marked;
		}
		$result = self::vwv_http( $data, 'POST', '/v2/checkout/orders/' . $row['order'] . '/capture', new stdClass(), $row['capture_key'] );
		return is_wp_error( $result ) ? $result : self::vwv_reconcile( $id );
	}

	/**
	 * Authenticates receipt ownership, then reconciles actual current payment.
	 *
	 * @since 1.0.0
	 * @param string $id Internal receipt digest.
	 * @return array|WP_Error Status and request-local proof handle or denial.
	 */
	public static function vwv_reconcile( $id ) {
		$loaded = self::vwv_load( $id, true );
		return is_wp_error( $loaded ) ? $loaded : self::vwv_refresh( $id, true );
	}

	/**
	 * Reconciles authenticated Orders and capture resources outside CAS.
	 *
	 * @since 1.0.0
	 * @param string $id Internal receipt digest already authorized by caller/webhook.
	 * @param bool   $prove Optional. Issue recipient request proof. Default false.
	 * @return array|WP_Error Current receipt status and ephemeral verified proof.
	 */
	private static function vwv_refresh( $id, $prove = false ) {
		foreach ( self::$vwv_proofs as $handle => $previous ) {
			if ( $previous['receipt'] === $id ) {
				unset( self::$vwv_proofs[ $handle ] );
			}
		}
		$loaded = self::vwv_load( $id, false );
		if ( is_wp_error( $loaded ) ) {
			return $loaded;
		}
		list( $data, $row ) = $loaded;
		$order              = self::vwv_http( $data, 'GET', '/v2/checkout/orders/' . $row['order'] );
		if ( is_wp_error( $order ) ) {
			return $order;
		}
		if ( ! self::vwv_order_matches( $order, $row, $data ) ) {
			return self::vwv_error( 'payment_binding' );
		}
		$captures = $order['purchase_units'][0]['payments']['captures'] ?? array();
		if ( ! is_array( $captures ) || 1 !== count( $captures ) || ! self::vwv_provider_id( $captures[0]['id'] ?? null ) ) {
			return self::vwv_error( 'pending' );
		}
		$capture = self::vwv_http( $data, 'GET', '/v2/payments/captures/' . $captures[0]['id'] );
		if ( is_wp_error( $capture ) ) {
			return $capture;
		}
		if ( ( $capture['id'] ?? null ) !== $captures[0]['id'] || ( $capture['supplementary_data']['related_ids']['order_id'] ?? null ) !== $row['order'] || ! self::vwv_amount_matches( $capture['amount'] ?? null, $row['offer'] ) || ( $capture['payee']['merchant_id'] ?? null ) !== $data['merchant'] || true !== ( $capture['final_capture'] ?? null ) ) {
			return self::vwv_error( 'payment_binding' );
		}
		$status = $capture['status'] ?? '';
		$refund = in_array( $status, array( 'REFUNDED', 'PARTIALLY_REFUNDED' ), true );
		$paid   = 'COMPLETED' === $status && 'COMPLETED' === ( $order['status'] ?? null );
		if ( ! $paid && ! $refund && ! in_array( $status, array( 'REVERSED', 'DECLINED', 'FAILED' ), true ) ) {
			return self::vwv_error( 'pending' );
		}
		$revoked = $row['revoked'] || ( $refund && $row['offer']['revoke_refund'] ) || in_array( $status, array( 'REVERSED', 'DECLINED', 'FAILED' ), true );
		if ( $refund && 0 === $row['paid'] ) {
			$revoked = true;
		}
		$time = is_string( $capture['create_time'] ?? null ) ? strtotime( $capture['create_time'] ) : false;
		if ( $paid && ( false === $time || 1 > $time || $time > time() + 60 ) ) {
			return self::vwv_error( 'payment_time' );
		}
		$patch = array(
			'capture'  => $capture['id'],
			'status'   => $revoked ? 'revoked' : 'paid',
			'revoked'  => $revoked,
			'paid'     => $row['paid'] ? $row['paid'] : ( $paid ? $time : 0 ),
			'verified' => time(),
		);
		$saved = self::vwv_update( $id, $row, $patch );
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$row = $saved['paypal']['receipts'][ $id ];
		if ( $prove && ! $row['revoked'] ) {
			$proof                      = bin2hex( random_bytes( 32 ) );
			self::$vwv_proofs[ $proof ] = array(
				'receipt'     => $id,
				'fingerprint' => self::vwv_fingerprint( $row ),
				'deadline'    => time() + 30,
			);
		} else {
			$proof = '';
		}
		$processed = self::vwv_fulfill( $id );
		if ( is_wp_error( $processed ) ) {
			if ( '' !== $proof ) {
				unset( self::$vwv_proofs[ $proof ] );
			}
			return $processed;
		}
		return array(
			'receipt' => $id,
			'status'  => $row['status'],
			'proof'   => $proof,
		);
	}

	/**
	 * Processes a durable receipt after authenticating its current owner/session.
	 *
	 * @since 1.0.0
	 * @param string $id Internal receipt digest.
	 * @return array|WP_Error Idempotent fulfillment result or retryable failure.
	 */
	public static function vwv_process( $id ) {
		$loaded = self::vwv_load( $id, true );
		return is_wp_error( $loaded ) ? $loaded : self::vwv_refresh( $id, true );
	}

	/**
	 * Invokes the main bridge outside CAS and retains truthful retry status.
	 *
	 * @since 1.0.0
	 * @param string $id Already-authorized current receipt.
	 * @return array|WP_Error Safe fulfillment result or bridge error.
	 */
	private static function vwv_fulfill( $id ) {
		$loaded = self::vwv_load( $id, false );
		if ( is_wp_error( $loaded ) ) {
			return $loaded;
		}
		list( $data, $row ) = $loaded;
		$action             = $row['revoked'] ? 'revoke' : 'grant';
		if ( $action === $row['fulfilled'] ) {
			return array(
				'receipt' => $id,
				'status'  => $row['status'],
			);
		}
		if ( ! is_callable( self::$vwv_bridge ) || ( 'grant' === $action && ( 'paid' !== $row['status'] || time() - $row['verified'] > 30 ) ) ) {
			return self::vwv_error( 'bridge' );
		}
		$receipt = array_merge(
			$row,
			array(
				'action'          => $action,
				'idempotency_key' => hash( 'sha256', $id . ':' . $row['file'] . ':' . $row['user'] . ':' . $row['offer_revision'] . ':' . $action ),
			)
		);
		$result  = call_user_func( self::$vwv_bridge, $receipt );
		$patch   = true === $result ? array(
			'fulfilled' => $action,
			'failure'   => '',
		) : array( 'failure' => 'bridge' );
		$saved   = self::vwv_update( $id, $row, $patch );
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		return true === $result ? array(
			'receipt' => $id,
			'status'  => $row['status'],
		) : ( is_wp_error( $result ) ? $result : self::vwv_error( 'bridge' ) );
	}

	/**
	 * Verifies genuine webhook signature, deduplicates and reconciles current state.
	 *
	 * @since 1.0.0
	 * @param string $raw Exact raw JSON request body, maximum 262144 bytes.
	 * @param array  $headers Native HTTP headers, never browser success flags.
	 * @return array|WP_Error Persisted verified delivery result or retryable denial.
	 */
	public static function vwv_webhook( $raw, array $headers ) {
		if ( ! is_string( $raw ) || 262144 < strlen( $raw ) ) {
			return self::vwv_error( 'webhook' );
		}
		$event = json_decode( $raw, true, 32 );
		if ( ! is_array( $event ) || ! is_string( $event['id'] ?? null ) || 1 !== preg_match( '/^[a-zA-Z0-9_-]{1,128}$/D', $event['id'] ) ) {
			return self::vwv_error( 'webhook' );
		}
		$state = VWV_Admission::vwv_read();
		$data  = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( is_wp_error( $data ) || ! $data['enabled'] ) {
			return is_wp_error( $data ) ? $data : self::vwv_error( 'disabled' );
		}
		$headers = array_change_key_case( $headers, CASE_LOWER );
		$body    = array(
			'webhook_id'    => $data['webhook'],
			'webhook_event' => json_decode( $raw, false, 32 ),
		);
		foreach ( array( 'auth_algo', 'cert_url', 'transmission_id', 'transmission_sig', 'transmission_time' ) as $key ) {
			$name  = 'paypal-' . str_replace( '_', '-', $key );
			$value = $headers[ $name ] ?? null;
			$value = is_array( $value ) && array_is_list( $value ) && 1 === count( $value ) ? $value[0] : $value;
			if ( ! is_string( $value ) || '' === $value || 2048 < strlen( $value ) || str_contains( $value, "\r" ) || str_contains( $value, "\n" ) ) {
				return self::vwv_error( 'webhook_headers' );
			}
			$body[ $key ] = $value;
		}
		$certificate = wp_parse_url( $body['cert_url'] );
		$hosts       = 'live' === $data['environment'] ? array( 'api.paypal.com', 'api-m.paypal.com' ) : array( 'api.sandbox.paypal.com', 'api-m.sandbox.paypal.com' );
		if ( 'SHA256withRSA' !== $body['auth_algo'] || 'https' !== ( $certificate['scheme'] ?? null ) || ! in_array( $certificate['host'] ?? null, $hosts, true ) || isset( $certificate['user'] ) || isset( $certificate['pass'] ) || false === strtotime( $body['transmission_time'] ) ) {
			return self::vwv_error( 'webhook_headers' );
		}
		$verified = self::vwv_http( $data, 'POST', '/v1/notifications/verify-webhook-signature', $body );
		if ( is_wp_error( $verified ) || 'SUCCESS' !== ( $verified['verification_status'] ?? null ) ) {
			return is_wp_error( $verified ) ? $verified : self::vwv_error( 'signature' );
		}
		$type = $event['event_type'] ?? '';
		if ( ! in_array( $type, array( 'PAYMENT.CAPTURE.COMPLETED', 'PAYMENT.CAPTURE.REFUNDED', 'PAYMENT.CAPTURE.REVERSED', 'PAYMENT.CAPTURE.DENIED' ), true ) ) {
			return array( 'status' => 'ignored' );
		}
		$order   = $event['resource']['supplementary_data']['related_ids']['order_id'] ?? '';
		$capture = $event['resource']['supplementary_data']['related_ids']['capture_id'] ?? ( 'PAYMENT.CAPTURE.REFUNDED' === $type ? '' : ( $event['resource']['id'] ?? '' ) );
		$links   = $event['resource']['links'] ?? array();
		if ( ! is_array( $links ) || 30 < count( $links ) ) {
			return self::vwv_error( 'webhook' );
		}
		foreach ( $links as $link ) {
			if ( ! is_array( $link ) || 'up' !== ( $link['rel'] ?? null ) || ! is_string( $link['href'] ?? null ) ) {
				continue;
			}
			$url = wp_parse_url( $link['href'] );
			if ( 'https' !== ( $url['scheme'] ?? null ) || ! in_array( $url['host'] ?? null, $hosts, true ) || isset( $url['user'] ) || isset( $url['pass'] ) || isset( $url['query'] ) || isset( $url['fragment'] ) ) {
				return self::vwv_error( 'webhook_binding' );
			}
			if ( 1 === preg_match( '~^/v2/payments/captures/([A-Za-z0-9]{6,64})$~D', $url['path'] ?? '', $matches ) ) {
				$capture = $matches[1];
			} elseif ( 1 === preg_match( '~^/v2/checkout/orders/([A-Za-z0-9]{6,64})$~D', $url['path'] ?? '', $matches ) ) {
				$order = $matches[1];
			}
		}
		$id = '';
		foreach ( $data['receipts'] as $candidate => $row ) {
			if ( ! is_array( $row ) || ! self::vwv_receipt( $row ) ) {
				return self::vwv_error( 'state' );
			}
			if ( ( '' !== $order && $row['order'] === $order ) || ( '' !== $row['capture'] && $row['capture'] === $capture ) ) {
				$id = $candidate;
				break;
			}
		}
		if ( '' === $id ) {
			return self::vwv_error( 'unassociated_event' );
		}
		$digest = hash( 'sha256', $raw );
		$saved  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $event, $id, $digest ) {
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) ) {
					return $data;
				}
				$old = $data['events'][ $event['id'] ] ?? null;
				if ( ( null !== $old && ( $old['receipt'] !== $id || ! hash_equals( $old['digest'], $digest ) ) ) || ( null === $old && 20000 <= count( $data['events'] ) ) ) {
					return self::vwv_error( 'event_replay' );
				}
				$data['events'][ $event['id'] ] = array(
					'receipt' => $id,
					'digest'  => $digest,
				);
				$state['paypal']                = $data;
				return $state;
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		if ( 'PAYMENT.CAPTURE.REVERSED' === $type ) {
			$row = $saved['paypal']['receipts'][ $id ];
			if ( '' === $row['capture'] || $capture !== $row['capture'] ) {
				return self::vwv_error( 'reversal_binding', true );
			}
			$revoked = self::vwv_update(
				$id,
				$row,
				array(
					'revoked' => true,
					'status'  => 'revoked',
				)
			);
			return is_wp_error( $revoked ) ? $revoked : self::vwv_fulfill( $id );
		}
		return self::vwv_refresh( $id );
	}

	/**
	 * Checks pure same-candidate ephemeral evidence for policy composition.
	 *
	 * @since 1.0.0
	 * @param int   $user Actual trusted WordPress subject.
	 * @param int   $file Protected file ID.
	 * @param array $rule Optional request-local proof handle under proof key.
	 * @return true|WP_Error Verified current request entitlement or denial.
	 */
	public static function vwv_entitled( $user, $file, array $rule ) {
		$state  = VWV_Admission::vwv_read();
		$result = is_wp_error( $state ) ? $state : self::vwv_limits( $state, $user, $file, $rule );
		return is_wp_error( $result ) ? $result : true;
	}

	/**
	 * Returns the intended quota only after pure private request-proof validation.
	 *
	 * @since 1.0.0
	 * @param array $state Same admission candidate used for every other policy.
	 * @param int   $user Explicit verified subject.
	 * @param int   $file Protected file ID.
	 * @param array $rule Optional proof handle; default searches private request registry.
	 * @return array|WP_Error Typed same-candidate quota descriptor or denial.
	 */
	public static function vwv_limits( array $state, $user, $file, array $rule = array() ) {
		$data = self::vwv_namespace( $state );
		if ( is_wp_error( $data ) || ! is_int( $user ) || 0 > $user || ! is_int( $file ) || 1 > $file || array_diff( array_keys( $rule ), array( 'proof' ) ) || ( array_key_exists( 'proof', $rule ) && ! self::vwv_digest( $rule['proof'] ) ) ) {
			return is_wp_error( $data ) ? $data : self::vwv_error( 'proof' );
		}
		$subject = self::vwv_subject();
		if ( is_wp_error( $subject ) || $subject['user'] !== $user ) {
			return self::vwv_error( 'subject' );
		}
		foreach ( self::$vwv_proofs as $handle => $proof ) {
			if ( isset( $rule['proof'] ) && $rule['proof'] !== $handle ) {
				continue;
			}
			$row = $data['receipts'][ $proof['receipt'] ] ?? null;
			if ( ! is_array( $row ) || ! self::vwv_current( $data, $row ) || $row['user'] !== $user || $row['file'] !== $file || ! self::vwv_owned( $row, $subject ) || $proof['deadline'] <= time() || ! hash_equals( $proof['fingerprint'], self::vwv_fingerprint( $row ) ) || $row['revoked'] || 'paid' !== $row['status'] ) {
				continue;
			}
			$expires = $row['offer']['expires_after'] ? $row['paid'] + $row['offer']['expires_after'] : 0;
			if ( $expires && time() >= $expires ) {
				continue;
			}
			return array(
				'key'                 => 'paypal:' . $row['id'],
				'count'               => $row['offer']['count'],
				'expires'             => $expires,
				'bytes'               => 0,
				'period'              => 0,
				'concurrent'          => 0,
				'receipt'             => $row['id'],
				'config_revision'     => $row['config_revision'],
				'assignment_revision' => $row['offer_revision'],
				'generation'          => $row['capture'],
			);
		}
		return self::vwv_error( 'proof' );
	}

	/**
	 * Reads a current configured receipt and optional actual subject binding.
	 *
	 * @since 1.0.0
	 * @param string $id Internal digest.
	 * @param bool   $authorize Whether to require the actual current owner/session.
	 * @return array|WP_Error Namespace/receipt pair or denial.
	 */
	private static function vwv_load( $id, $authorize ) {
		if ( ! self::vwv_digest( $id ) ) {
			return self::vwv_error( 'receipt' );
		}
		$state = VWV_Admission::vwv_read();
		$data  = is_wp_error( $state ) ? $state : self::vwv_namespace( $state );
		if ( is_wp_error( $data ) ) {
			return $data;
		}
		$row = $data['receipts'][ $id ] ?? null;
		if ( ! is_array( $row ) || ! self::vwv_current( $data, $row ) || ! self::vwv_provider_id( $row['order'] ?? null ) ) {
			return self::vwv_error( 'receipt' );
		}
		if ( $authorize ) {
			$subject = self::vwv_subject();
			if ( is_wp_error( $subject ) || ! self::vwv_owned( $row, $subject ) ) {
				return self::vwv_error( 'subject' );
			}
		}
		return array( $data, $row );
	}

	/**
	 * Compares actual server subject and session with the immutable receipt.
	 *
	 * @since 1.0.0
	 * @param array $row Internal receipt.
	 * @param array $subject Verified server user/session.
	 * @return bool Whether both identities match exactly.
	 */
	private static function vwv_owned( array $row, array $subject ) {
		return $row['user'] === $subject['user'] && hash_equals( $row['session'], $subject['session'] );
	}

	/**
	 * Requires enabled current environment/merchant and exact offer revisions.
	 *
	 * @since 1.0.0
	 * @param array $data Current namespace.
	 * @param array $row Immutable receipt.
	 * @return bool Whether the purchase remains configured for this file.
	 */
	private static function vwv_current( array $data, array $row ) {
		if ( ! self::vwv_receipt( $row ) ) {
			return false;
		}
		$offer = $data['offers'][ $row['file'] ] ?? null;
		return $data['enabled'] && is_array( $offer ) && $row['config_revision'] === $data['revision'] && ( $offer['revision'] ?? null ) === $row['offer_revision'] && ( $offer['offer'] ?? null ) === $row['offer'];
	}

	/**
	 * Rejects malformed durable receipts before reading security-sensitive fields.
	 *
	 * @since 1.0.0
	 * @param array $row Candidate internal receipt.
	 * @return bool Whether all required security facts have their actual types.
	 */
	private static function vwv_receipt( array $row ) {
		if ( array_diff( array_keys( $row ), array( 'id', 'file', 'user', 'session', 'offer', 'offer_revision', 'config_revision', 'order', 'capture', 'create_key', 'capture_key', 'created', 'paid', 'verified', 'status', 'revoked', 'fulfilled', 'failure' ) ) || ! is_array( $row['offer'] ?? null ) || self::vwv_validate_offer( $row['offer'] ) !== $row['offer'] ) {
			return false;
		}
		if ( ! self::vwv_digest( $row['id'] ?? null ) || ! self::vwv_digest( $row['session'] ?? null ) || ! is_int( $row['file'] ?? null ) || 1 > $row['file'] || ! is_int( $row['user'] ?? null ) || 0 > $row['user'] || ! is_array( $row['offer'] ?? null ) || is_wp_error( self::vwv_validate_offer( $row['offer'] ) ) || ! is_bool( $row['revoked'] ?? null ) || ! in_array( $row['status'] ?? null, array( 'creating', 'created', 'capturing', 'paid', 'revoked' ), true ) || ! in_array( $row['fulfilled'] ?? null, array( '', 'grant', 'revoke' ), true ) || ! is_string( $row['failure'] ?? null ) ) {
			return false;
		}
		foreach ( array( 'offer_revision', 'config_revision' ) as $key ) {
			if ( ! is_string( $row[ $key ] ?? null ) || 1 !== preg_match( '/^[a-f0-9]{32}$/D', $row[ $key ] ) ) {
				return false;
			}
		}
		foreach ( array( 'created', 'paid', 'verified' ) as $key ) {
			if ( ! is_int( $row[ $key ] ?? null ) || 0 > $row[ $key ] ) {
				return false;
			}
		}
		foreach ( array( 'order', 'capture' ) as $key ) {
			if ( ! is_string( $row[ $key ] ?? null ) || ( '' !== $row[ $key ] && ! self::vwv_provider_id( $row[ $key ] ) ) ) {
				return false;
			}
		}
		return ( $row['create_key'] ?? null ) === $row['id'] . '-create' && ( $row['capture_key'] ?? null ) === $row['id'] . '-capture';
	}

	/**
	 * Atomically publishes verified receipt state without bridge effects.
	 *
	 * Revocation is monotonic; competing responses cannot replace an order or
	 * capture association. A capture can belong to only one local receipt.
	 *
	 * @since 1.0.0
	 * @param string $id Receipt digest.
	 * @param array  $expected Immutable reference snapshot.
	 * @param array  $patch Narrow internally constructed transition.
	 * @return array|WP_Error Saved state or conflict.
	 */
	private static function vwv_update( $id, array $expected, array $patch ) {
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $id, $expected, $patch ) {
				$data = self::vwv_namespace( $state );
				if ( is_wp_error( $data ) ) {
					return $data;
				}
				$row = $data['receipts'][ $id ] ?? null;
				if ( ! is_array( $row ) || ! self::vwv_current( $data, $row ) || $row['offer_revision'] !== $expected['offer_revision'] || $row['user'] !== $expected['user'] || $row['file'] !== $expected['file'] ) {
					return self::vwv_error( 'conflict' );
				}
				foreach ( array( 'order', 'capture' ) as $field ) {
					if ( isset( $patch[ $field ] ) && '' !== $row[ $field ] && $patch[ $field ] !== $row[ $field ] ) {
						return self::vwv_error( 'conflict' );
					}
				}
				if ( isset( $patch['capture'] ) ) {
					$owner = $data['captures'][ $patch['capture'] ] ?? $id;
					if ( $owner !== $id ) {
						return self::vwv_error( 'capture_replay' );
					}
					$data['captures'][ $patch['capture'] ] = $id;
				}
				$next = array_merge( $row, $patch );
				if ( in_array( $row['status'], array( 'paid', 'revoked' ), true ) && in_array( $patch['status'] ?? '', array( 'created', 'capturing' ), true ) ) {
					$next['status'] = $row['status'];
				}
				if ( $row['revoked'] ) {
					$next['revoked'] = true;
					$next['status']  = 'revoked';
					if ( 'grant' === ( $patch['fulfilled'] ?? '' ) ) {
						return self::vwv_error( 'revoked' );
					}
				}
				if ( ( $next['revoked'] ? 'revoke' : 'grant' ) === $row['fulfilled'] && isset( $patch['failure'] ) ) {
					$next['failure'] = '';
				}
				$data['receipts'][ $id ] = $next;
				$state['paypal']         = $data;
				return $state;
			}
		);
	}

	/**
	 * Validates the single immutable intended purchase unit and digital item.
	 *
	 * @since 1.0.0
	 * @param array $order Authenticated provider order response.
	 * @param array $row Internal receipt.
	 * @param array $data Current settings.
	 * @return bool Whether order, payee, custom association, item and money match.
	 */
	private static function vwv_order_matches( array $order, array $row, array $data ) {
		$units = $order['purchase_units'] ?? null;
		if ( ( $order['id'] ?? null ) !== $row['order'] || 'CAPTURE' !== ( $order['intent'] ?? null ) || ! is_array( $units ) || 1 !== count( $units ) || ! isset( $units[0] ) ) {
			return false;
		}
		$unit  = $units[0];
		$items = $unit['items'] ?? null;
		return ( $unit['reference_id'] ?? null ) === $row['id'] && ( $unit['custom_id'] ?? null ) === $row['id'] && ( $unit['payee']['merchant_id'] ?? null ) === $data['merchant'] && self::vwv_amount_matches( $unit['amount'] ?? null, $row['offer'] ) && is_array( $items ) && 1 === count( $items ) && ( $items[0]['sku'] ?? null ) === $row['offer']['item'] && '1' === ( $items[0]['quantity'] ?? null ) && self::vwv_amount_matches( $items[0]['unit_amount'] ?? null, $row['offer'] );
	}

	/**
	 * Compares provider money without floating-point conversion or rounding.
	 *
	 * @since 1.0.0
	 * @param mixed $money Provider money object decoded as array.
	 * @param array $offer Server-configured exact money.
	 * @return bool Whether exact supported decimal and currency agree.
	 */
	private static function vwv_amount_matches( $money, array $offer ) {
		return is_array( $money ) && ( $money['currency_code'] ?? null ) === $offer['currency'] && ( $money['value'] ?? null ) === $offer['value'];
	}

	/**
	 * Validates documented supported currencies and their integer/two-digit scale.
	 *
	 * @since 1.0.0
	 * @param mixed  $value Positive canonical decimal string.
	 * @param string $currency Supported ISO currency code.
	 * @return bool Whether the intended amount is supported without rounding.
	 */
	private static function vwv_money( $value, $currency ) {
		$zero = array( 'HUF', 'JPY', 'TWD' );
		$two  = array( 'AUD', 'BRL', 'CAD', 'CHF', 'CNY', 'CZK', 'DKK', 'EUR', 'GBP', 'HKD', 'ILS', 'MXN', 'MYR', 'NOK', 'NZD', 'PHP', 'PLN', 'RUB', 'SEK', 'SGD', 'THB', 'USD' );
		if ( ! is_string( $value ) || ! in_array( $currency, array_merge( $zero, $two ), true ) || 16 < strlen( $value ) ) {
			return false;
		}
		$pattern = in_array( $currency, $zero, true ) ? '/^[1-9][0-9]{0,10}$/D' : '/^(?:0|[1-9][0-9]{0,10})\.[0-9]{2}$/D';
		return 1 === preg_match( $pattern, $value ) && '0.00' !== $value;
	}

	/**
	 * Performs bounded authenticated requests to fixed official API paths only.
	 *
	 * @since 1.0.0
	 * @param array        $data Validated environment settings.
	 * @param string       $method GET or POST.
	 * @param string       $path Internally constructed official resource path.
	 * @param array|object $body Optional provider payload. Default empty array.
	 * @param string       $request_id Optional persisted idempotency key. Default empty.
	 * @return array|WP_Error Decoded successful response or safe retry/setup failure.
	 */
	private static function vwv_http( array $data, $method, $path, $body = array(), $request_id = '' ) {
		if ( ! $data['enabled'] || ! is_callable( self::$vwv_credentials ) ) {
			return self::vwv_error( 'configuration' );
		}
		$base = 'live' === $data['environment'] ? 'https://api-m.paypal.com' : 'https://api-m.sandbox.paypal.com';
		for ( $attempt = 0; $attempt < 2; ++$attempt ) {
			$token = self::vwv_token( $data, $base, 1 === $attempt );
			if ( is_wp_error( $token ) ) {
				return $token;
			}
			$args = array(
				'method'              => $method,
				'timeout'             => 20,
				'redirection'         => 0,
				'sslverify'           => true,
				'reject_unsafe_urls'  => true,
				'limit_response_size' => 262144,
				'headers'             => array(
					'Authorization' => 'Bearer ' . $token,
					'Content-Type'  => 'application/json',
					'Prefer'        => 'return=representation',
				),
			);
			if ( '' !== $request_id ) {
				$args['headers']['PayPal-Request-Id'] = $request_id;
			}
			if ( 'POST' === $method ) {
				$args['body'] = wp_json_encode( $body );
				if ( ! is_string( $args['body'] ) ) {
					return self::vwv_error( 'encoding' );
				}
			}
			$response = wp_remote_request( $base . $path, $args );
			if ( is_wp_error( $response ) ) {
				return self::vwv_error( 'transport', true );
			}
			$code = wp_remote_retrieve_response_code( $response );
			if ( 401 === $code && 0 === $attempt ) {
				continue;
			}
			if ( 200 > $code || 300 <= $code ) {
				return self::vwv_error( 'http_' . $code, 429 === $code || 500 <= $code );
			}
			$decoded = json_decode( wp_remote_retrieve_body( $response ), true, 32 );
			return is_array( $decoded ) ? $decoded : self::vwv_error( 'response' );
		}
		return self::vwv_error( 'authentication' );
	}

	/**
	 * Gets expiring client-credentials OAuth tokens without requesting extra scopes.
	 *
	 * @since 1.0.0
	 * @param array  $data Current environment settings.
	 * @param string $base Fixed official host.
	 * @param bool   $renew Whether one authenticated request requested renewal.
	 * @return string|WP_Error Private token or setup/transport failure.
	 */
	private static function vwv_token( array $data, $base, $renew ) {
		$credentials = self::vwv_credentials( $data['environment'] );
		if ( is_wp_error( $credentials ) ) {
			return $credentials;
		}
		$key = hash( 'sha256', $base . ':' . $credentials['client_id'] . ':' . $credentials['secret'] );
		$old = self::$vwv_tokens[ $key ] ?? null;
		if ( ! $renew && is_array( $old ) && time() < $old['expires'] ) {
			return $old['token'];
		}
		$response = wp_remote_post(
			$base . '/v1/oauth2/token',
			array(
				'timeout'             => 20,
				'redirection'         => 0,
				'sslverify'           => true,
				'reject_unsafe_urls'  => true,
				'limit_response_size' => 65536,
				'headers'             => array(
					'Authorization' => 'Basic ' . sodium_bin2base64( $credentials['client_id'] . ':' . $credentials['secret'], SODIUM_BASE64_VARIANT_ORIGINAL ),
					'Content-Type'  => 'application/x-www-form-urlencoded',
				),
				'body'                => array( 'grant_type' => 'client_credentials' ),
			)
		);
		if ( is_wp_error( $response ) ) {
			return self::vwv_error( 'transport', true );
		}
		$code = wp_remote_retrieve_response_code( $response );
		$body = json_decode( wp_remote_retrieve_body( $response ), true, 16 );
		if ( 200 !== $code || ! is_array( $body ) || ! is_string( $body['access_token'] ?? null ) || 1 !== preg_match( '/^[!-~]{8,4096}$/D', $body['access_token'] ) || 'Bearer' !== ( $body['token_type'] ?? null ) || ! is_int( $body['expires_in'] ?? null ) || 1 > $body['expires_in'] || 86400 < $body['expires_in'] ) {
			return self::vwv_error( 'authentication', 429 === $code || 500 <= $code );
		}
		self::$vwv_tokens[ $key ] = array(
			'token'   => $body['access_token'],
			'expires' => time() + max( 0, $body['expires_in'] - 30 ),
		);
		return $body['access_token'];
	}

	/**
	 * Resolves actual privately configured credentials without a network call.
	 *
	 * @since 1.0.0
	 * @param string $environment Current fixed environment selector.
	 * @return array|WP_Error Valid private client credentials or setup requirement.
	 */
	private static function vwv_credentials( $environment ) {
		if ( ! function_exists( 'sodium_bin2base64' ) || ! is_callable( self::$vwv_credentials ) ) {
			return self::vwv_error( 'configuration' );
		}
		$credentials = call_user_func( self::$vwv_credentials, $environment );
		if ( ! is_array( $credentials ) || ! is_string( $credentials['client_id'] ?? null ) || ! is_string( $credentials['secret'] ?? null ) || 1 !== preg_match( '/^[A-Za-z0-9_-]{8,256}$/D', $credentials['client_id'] ) || 1 !== preg_match( '/^[!-~]{8,512}$/D', $credentials['secret'] ) ) {
			return self::vwv_error( 'configuration' );
		}
		return $credentials;
	}

	/**
	 * Fingerprints payment/security facts while excluding bridge bookkeeping.
	 *
	 * @since 1.0.0
	 * @param array $row Internal receipt.
	 * @return string SHA256 of exact immutable/current payment fields.
	 */
	private static function vwv_fingerprint( array $row ) {
		unset( $row['fulfilled'], $row['failure'] );
		return hash( 'sha256', wp_json_encode( $row ) );
	}

	/**
	 * Validates bounded native provider identifiers before constructing paths.
	 *
	 * @since 1.0.0
	 * @param mixed $id Provider order/capture/merchant/webhook identifier.
	 * @return bool Whether safe canonical alphanumeric ID is present.
	 */
	private static function vwv_provider_id( $id ) {
		return is_string( $id ) && 1 === preg_match( '/^[A-Za-z0-9]{6,64}$/D', $id );
	}

	/**
	 * Validates cryptographic local identifiers without coercion.
	 *
	 * @since 1.0.0
	 * @param mixed $id Candidate local digest.
	 * @return bool Whether exactly 32 bytes are hex encoded.
	 */
	private static function vwv_digest( $id ) {
		return is_string( $id ) && 1 === preg_match( '/^[a-f0-9]{64}$/D', $id );
	}

	/**
	 * Returns non-disclosing errors without payer data, credentials or raw bodies.
	 *
	 * @since 1.0.0
	 * @param string $reason Safe machine failure category.
	 * @param bool   $retryable Optional transient failure flag. Default false.
	 * @return WP_Error Actionable configuration/payment failure.
	 */
	private static function vwv_error( $reason, $retryable = false ) {
		return new WP_Error( 'vwv_paypal_' . $reason, __( 'Review the payment configuration or retry verification of the intended payment.', 'vaultweave' ), array( 'retryable' => $retryable ) );
	}
}
