<?php
/**
 * Private payment configuration and explicit outside-transaction preparation.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Composes verified domains without creating another payment or quota engine.
 *
 * @since 1.0.0
 */
final class VWV_Commerce_Runtime {

	/**
	 * Trusted outside-CAS checkout, native fulfillment and private result bridges.
	 *
	 * @var array
	 */
	private static $vwv_bridge = array();

	/**
	 * Genuine request-local prepared facts; never persisted or sent to browsers.
	 *
	 * @var array
	 */
	private static $vwv_prepared = array();

	/**
	 * Exact request-local file selections; false records a competing selection.
	 *
	 * @var array
	 */
	private static $vwv_contexts = array();

	/**
	 * Message translated outside candidate validation.
	 *
	 * @var string
	 */
	private static $vwv_candidate_message = '';

	/**
	 * Registers resolvers only; loading never configures or contacts a provider.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		VWV_PayPal::vwv_set_credentials( array( __CLASS__, 'vwv_credentials' ) );
		VWV_PayPal::vwv_set_context( array( __CLASS__, 'vwv_subject' ) );
		VWV_PayPal::vwv_set_bridge( array( __CLASS__, 'vwv_fulfill' ) );
	}

	/**
	 * Supplies main-owned real Policy, native effect and protected-result callers.
	 *
	 * None is called inside a candidate validator or an Admission callback.
	 *
	 * @since 1.0.0
	 * @param callable $checkout Current checkout Policy, strict true or WP_Error.
	 * @param callable $fulfill Native effect/reconciliation, true or WP_Error.
	 * @param callable $result Current native link/token proof, private HTML or WP_Error.
	 * @return void
	 */
	public static function vwv_set_bridge( callable $checkout, callable $fulfill, callable $result ) {
		self::$vwv_bridge = array( $checkout, $fulfill, $result );
	}

	/**
	 * Returns an actionable safe failure without provider responses or secrets.
	 *
	 * @since 1.0.0
	 * @param string $code Failure identity.
	 * @return WP_Error
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_commerce_runtime_' . $code, __( 'Paid access is unavailable. Check current permissions, payment setup and the existing payment outcome before retrying. No new payment should replace an uncertain one.', 'vaultweave' ) );
	}


	/**
	 * Creates a fresh native error without translations, constructor-add hooks or callbacks.
	 *
	 * @since 1.0.0
	 * @param string $code Fixed safe failure reason.
	 * @return WP_Error Callback-free candidate denial.
	 */
	private static function vwv_candidate_error( $code ) {
		$error = new WP_Error();
		$error->errors[ 'vwv_commerce_runtime_' . $code ] = array( self::$vwv_candidate_message );
		return $error;
	}

	/**
	 * Encodes exact once-unslashed native cookie bytes without authentication hooks.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error Encoded account cookie or a callback-free denial.
	 */
	private static function vwv_cookie() {
		if ( ! defined( 'LOGGED_IN_COOKIE' ) || ! isset( $_COOKIE[ LOGGED_IN_COOKIE ] ) || ! is_string( $_COOKIE[ LOGGED_IN_COOKIE ] ) ) {
			return self::vwv_candidate_error( 'session' );
		}
		$value = filter_var( wp_unslash( $_COOKIE[ LOGGED_IN_COOKIE ] ), FILTER_SANITIZE_ENCODED );
		return is_string( $value ) && '' !== $value && strlen( $value ) <= 8192 ? $value : self::vwv_candidate_error( 'session' );
	}

	/**
	 * Rechecks actual current native object, account and cookie using scalar operations.
	 *
	 * @since 1.0.0
	 * @param array $proof Genuine request-local preparation.
	 * @return bool Whether native identity is still exact.
	 */
	private static function vwv_identity_matches( array $proof ) {
		$user   = $GLOBALS['current_user'] ?? null;
		$cookie = self::vwv_cookie();
		return $user instanceof WP_User && $user === $proof['native_user'] && $user->ID === $proof['subject']['user'] && ! $cookie instanceof WP_Error && $cookie === $proof['cookie'];
	}

	/**
	 * Resolves only an already prepared exact current file selection, never prepares facts.
	 *
	 * Competing recipient or receipt selections remain ambiguous for this request.
	 *
	 * @since 1.0.0
	 * @param int $file Exact selected native file.
	 * @return string|WP_Error Genuine current handle or a callback-free denial.
	 */
	public static function vwv_prepared_context( int $file ) {
		$handle = self::$vwv_contexts['delivery'][ $file ] ?? false;
		$proof  = is_string( $handle ) ? ( self::$vwv_prepared[ $handle ] ?? null ) : null;
		return $file > 0 && is_array( $proof ) && 'delivery' === $proof['purpose'] && $proof['deadline'] > time() && self::vwv_identity_matches( $proof ) ? $handle : self::vwv_candidate_error( 'context' );
	}

	/**
	 * Derives the actual native signed-in buyer and current cookie binding.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Account/session or denial.
	 */
	public static function vwv_subject() {
		$user    = get_current_user_id();
		$session = wp_get_session_token();
		if ( ! is_int( $user ) || $user < 1 || ! get_userdata( $user ) || ! is_string( $session ) || '' === $session ) {
			return self::vwv_error( 'account' );
		}
		return array(
			'user'    => $user,
			'session' => hash( 'sha256', $session ),
		);
	}

	/**
	 * Requires actual administrator authority as well as a native cookie account.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Current identity or denial.
	 */
	private static function vwv_manager() {
		$subject = self::vwv_subject();
		return ! is_wp_error( $subject ) && current_user_can( 'manage_vwv' ) && current_user_can( 'manage_options' ) ? $subject : self::vwv_error( 'permission' );
	}

	/**
	 * Validates canonical revisions and digests without coercion.
	 *
	 * @since 1.0.0
	 * @param mixed $value Candidate value.
	 * @param int   $length Required lowercase hexadecimal length.
	 * @return bool Exact syntax.
	 */
	private static function vwv_hex( $value, $length ) {
		return is_string( $value ) && strlen( $value ) === $length && 1 === preg_match( '/^[a-f0-9]+$/D', $value );
	}

	/**
	 * Reads the bounded private credential namespace without initializing it.
	 *
	 * @since 1.0.0
	 * @param array $state Supplied Admission state.
	 * @return array|WP_Error Typed private state or denial.
	 */
	private static function vwv_private( array $state ) {
		$data = array_key_exists( 'payment_credentials', $state ) ? $state['payment_credentials'] : array(
			'schema'      => 1,
			'generations' => array(),
			'bindings'    => array(),
		);
		if ( ! is_array( $data ) || count( $data ) !== 3 || 1 !== ( $data['schema'] ?? null ) || ! is_array( $data['generations'] ?? null ) || ! is_array( $data['bindings'] ?? null ) || count( $data['generations'] ) > 32 || count( $data['bindings'] ) > 10000 || strlen( wp_json_encode( $data ) ) > 65536 ) {
			return self::vwv_error( 'private_state' );
		}
		foreach ( $data['generations'] as $generation => $row ) {
			if ( ! self::vwv_hex( $generation, 32 ) || ! is_array( $row ) || count( $row ) !== 4 || 1 !== ( $row['schema'] ?? null ) || ! in_array( $row['environment'] ?? null, array( 'sandbox', 'live' ), true ) || ! is_string( $row['box'] ?? null ) || strlen( $row['box'] ) > 8192 || strlen( $row['box'] ) < 80 || 0 !== strlen( $row['box'] ) % 2 || 1 !== preg_match( '/^[a-f0-9]+$/D', $row['box'] ) || ! is_int( $row['created'] ?? null ) || $row['created'] < 1 ) {
				return self::vwv_error( 'private_state' );
			}
		}
		foreach ( $data['bindings'] as $revision => $generation ) {
			if ( ! self::vwv_hex( $revision, 32 ) || ! self::vwv_hex( $generation, 32 ) || ! isset( $data['generations'][ $generation ] ) ) {
				return self::vwv_error( 'private_state' );
			}
		}
		return $data;
	}

	/**
	 * Derives a site/purpose key from native secrets; never stores or exports it.
	 *
	 * @since 1.0.0
	 * @param string $purpose Fixed purpose name.
	 * @return string|WP_Error Raw encryption key or unavailable.
	 */
	private static function vwv_key( $purpose ) {
		if ( ! function_exists( 'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt' ) ) {
			return self::vwv_error( 'sodium' );
		}
		return hash_hkdf( 'sha256', wp_salt( 'auth' ) . wp_salt( 'secure_auth' ), 32, 'vaultweave:' . $purpose, home_url( '/' ) );
	}

	/**
	 * Encrypts outside CAS with exact site, purpose and immutable associated data.
	 *
	 * @since 1.0.0
	 * @param string $plain Exact secret bytes.
	 * @param string $purpose Fixed private purpose.
	 * @param array  $binding Exact immutable identity.
	 * @return string|WP_Error Lowercase hex box or failure.
	 */
	private static function vwv_seal( $plain, $purpose, array $binding ) {
		$key = self::vwv_key( $purpose );
		if ( is_wp_error( $key ) ) {
			return $key;
		}
		$nonce = random_bytes( SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES );
		return bin2hex( $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt( $plain, wp_json_encode( array( home_url( '/' ), $purpose, $binding ) ), $nonce, $key ) );
	}

	/**
	 * Opens an exact private box without plaintext fallback or newest-generation lookup.
	 *
	 * @since 1.0.0
	 * @param string $box Canonical sealed hex representation.
	 * @param string $purpose Fixed private purpose.
	 * @param array  $binding Immutable associated data.
	 * @return string|WP_Error Original bytes or denial.
	 */
	private static function vwv_open( $box, $purpose, array $binding ) {
		$key = self::vwv_key( $purpose );
		if ( is_wp_error( $key ) || ! is_string( $box ) || strlen( $box ) < 80 || strlen( $box ) > 16384 || 0 !== strlen( $box ) % 2 || 1 !== preg_match( '/^[a-f0-9]+$/D', $box ) ) {
			return self::vwv_error( 'sealed' );
		}
		$bytes = hex2bin( $box );
		$size  = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
		$plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt( substr( $bytes, $size ), wp_json_encode( array( home_url( '/' ), $purpose, $binding ) ), substr( $bytes, 0, $size ), $key );
		return false === $plain ? self::vwv_error( 'sealed' ) : $plain;
	}

	/**
	 * Publishes an immutable credential generation, without activating it.
	 *
	 * @since 1.0.0
	 * @param string $environment Exact sandbox or live.
	 * @param string $client Exact client ID.
	 * @param string $secret Exact secret bytes, never trimmed or sanitized.
	 * @param string $expected Expected current configuration revision or empty absence.
	 * @return string|WP_Error New generation or failure; an unused envelope may remain.
	 */
	public static function vwv_store_credentials( $environment, $client, $secret, $expected ) {
		$actor = self::vwv_manager();
		if ( is_wp_error( $actor ) || ! in_array( $environment, array( 'sandbox', 'live' ), true ) || ! is_string( $client ) || 1 !== preg_match( '/^[A-Za-z0-9_-]{8,256}$/D', $client ) || ! is_string( $secret ) || 1 !== preg_match( '/^[!-~]{8,512}$/D', $secret ) || ( '' !== $expected && ! self::vwv_hex( $expected, 32 ) ) ) {
			return self::vwv_error( 'credentials' );
		}
		$generation = bin2hex( random_bytes( 16 ) );
		$box        = self::vwv_seal(
			wp_json_encode(
				array(
					'client_id' => $client,
					'secret'    => $secret,
				)
			),
			'paypal-credentials',
			array( $environment, $generation )
		);
		if ( is_wp_error( $box ) ) {
			return $box;
		}
		$row   = array(
			'schema'      => 1,
			'environment' => $environment,
			'box'         => $box,
			'created'     => time(),
		);
		$saved = VWV_Admission::vwv_change(
			static function ( $state ) use ( $actor, $expected, $generation, $row ) {
				$data   = self::vwv_private( $state );
				$config = VWV_PayPal::vwv_config_state( $state );
				if ( is_wp_error( $data ) || is_wp_error( $config ) || self::vwv_manager() !== $actor || $config['revision'] !== $expected || count( $data['generations'] ) >= 32 || isset( $data['generations'][ $generation ] ) ) {
					return self::vwv_error( 'credential_changed' );
				}
				$data['generations'][ $generation ] = $row;
				$state['payment_credentials']       = $data;
				return is_wp_error( self::vwv_private( $state ) ) ? self::vwv_error( 'capacity' ) : $state;
			}
		);
		return is_wp_error( $saved ) ? $saved : $generation;
	}

	/**
	 * Configures the existing domain then binds its exact published generation.
	 *
	 * @since 1.0.0
	 * @param array  $settings Existing domain settings with exact credential_revision.
	 * @param string $expected Current config revision, or empty absence.
	 * @return array|WP_Error Safe configured status or explicit incomplete publication.
	 */
	public static function vwv_configure( array $settings, $expected ) {
		$actor      = self::vwv_manager();
		$state      = VWV_Admission::vwv_read();
		$data       = is_wp_error( $state ) ? $state : self::vwv_private( $state );
		$generation = $settings['credential_revision'] ?? null;
		if ( is_wp_error( $actor ) || is_wp_error( $data ) || ! self::vwv_hex( $generation, 32 ) || ! isset( $data['generations'][ $generation ] ) || ( $settings['environment'] ?? null ) !== $data['generations'][ $generation ]['environment'] ) {
			return self::vwv_error( 'configuration' );
		}
		$saved = VWV_PayPal::vwv_configure( $settings, $expected );
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$revision = $saved['paypal']['revision'];
		$bound    = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $actor, $generation, $revision ) {
				$config = VWV_PayPal::vwv_config_state( $candidate );
				$vault  = self::vwv_private( $candidate );
				if ( is_wp_error( $config ) || is_wp_error( $vault ) || self::vwv_manager() !== $actor || $config['revision'] !== $revision || $config['credential_revision'] !== $generation || ! isset( $vault['generations'][ $generation ] ) || ( isset( $vault['bindings'][ $revision ] ) && $vault['bindings'][ $revision ] !== $generation ) ) {
					return self::vwv_error( 'binding_changed' );
				}
				$vault['bindings'][ $revision ]   = $generation;
				$candidate['payment_credentials'] = $vault;
				return is_wp_error( self::vwv_private( $candidate ) ) ? self::vwv_error( 'capacity' ) : $candidate;
			}
		);
		return is_wp_error( $bound ) ? $bound : array(
			'status'   => 'configured_unverified',
			'revision' => $revision,
		);
	}

	/**
	 * Removes only an unreferenced immutable generation in the same candidate.
	 *
	 * @since 1.0.0
	 * @param string $generation Exact generation to remove.
	 * @param int    $expected Exact Admission revision.
	 * @return array|WP_Error Safe saved result or denial.
	 */
	public static function vwv_remove_credentials( $generation, $expected ) {
		$actor = self::vwv_manager();
		if ( is_wp_error( $actor ) || ! self::vwv_hex( $generation, 32 ) || ! is_int( $expected ) || $expected < 0 ) {
			return self::vwv_error( 'permission' );
		}
		$saved = VWV_Admission::vwv_change(
			static function ( $state ) use ( $actor, $generation, $expected ) {
				$data   = self::vwv_private( $state );
				$config = VWV_PayPal::vwv_config_state( $state );
				if ( is_wp_error( $data ) || is_wp_error( $config ) || self::vwv_manager() !== $actor || $state['revision'] !== $expected || $config['credential_revision'] === $generation || ! isset( $data['generations'][ $generation ] ) ) {
					return self::vwv_error( 'referenced' );
				}
				foreach ( $state['paypal']['receipts'] ?? array() as $id => $unused ) {
					$row = VWV_PayPal::vwv_receipt_state( $state, $id );
					if ( is_wp_error( $row ) || ! isset( $data['bindings'][ $row['config_revision'] ] ) || $data['bindings'][ $row['config_revision'] ] === $generation ) {
						return self::vwv_error( 'referenced' );
					}
				}
				unset( $data['generations'][ $generation ] );
				foreach ( $data['bindings'] as $revision => $value ) {
					if ( $value === $generation ) {
						unset( $data['bindings'][ $revision ] );
					}
				}
				$state['payment_credentials'] = $data;
				return $state;
			}
		);
		return is_wp_error( $saved ) ? $saved : array( 'status' => 'removed' );
	}

	/**
	 * Resolves only the exact current environment, generation and config binding.
	 *
	 * @since 1.0.0
	 * @param string $environment Official fixed environment.
	 * @param string $generation Exact generation; empty legacy lookup deliberately denies.
	 * @return array|WP_Error Private client_id/secret, never a response DTO.
	 */
	public static function vwv_credentials( $environment, $generation = '' ) {
		$state  = VWV_Admission::vwv_read();
		$data   = is_wp_error( $state ) ? $state : self::vwv_private( $state );
		$config = is_wp_error( $state ) ? $state : VWV_PayPal::vwv_config_state( $state );
		if ( is_wp_error( $data ) || is_wp_error( $config ) || ! self::vwv_hex( $generation, 32 ) || $config['environment'] !== $environment || $config['credential_revision'] !== $generation || ( $data['bindings'][ $config['revision'] ] ?? null ) !== $generation || ( $data['generations'][ $generation ]['environment'] ?? null ) !== $environment ) {
			return self::vwv_error( 'credentials' );
		}
		$plain = self::vwv_open( $data['generations'][ $generation ]['box'], 'paypal-credentials', array( $environment, $generation ) );
		$value = is_wp_error( $plain ) ? null : json_decode( $plain, true );
		return is_array( $value ) && count( $value ) === 2 && is_string( $value['client_id'] ?? null ) && is_string( $value['secret'] ?? null ) ? $value : self::vwv_error( 'credentials' );
	}

	/**
	 * Lists only generation handles and safe management labels, never ciphertext.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe manager-only credential catalog.
	 */
	public static function vwv_credential_catalog() {
		$actor  = self::vwv_manager();
		$state  = VWV_Admission::vwv_read();
		$data   = is_wp_error( $state ) ? $state : self::vwv_private( $state );
		$config = is_wp_error( $state ) ? $state : VWV_PayPal::vwv_config_state( $state );
		if ( is_wp_error( $actor ) || is_wp_error( $data ) || is_wp_error( $config ) ) {
			return self::vwv_error( 'permission' );
		}
		$rows = array();
		foreach ( $data['generations'] as $generation => $row ) {
			$rows[] = array(
				'generation'  => $generation,
				'environment' => $row['environment'],
				'current'     => $config['credential_revision'] === $generation,
			);
		}
		return $rows;
	}

	/**
	 * Reports safe setup states, never secret boxes or financial ledger content.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe statuses or malformed state.
	 */
	public static function vwv_status() {
		$state  = VWV_Admission::vwv_read();
		$config = is_wp_error( $state ) ? $state : VWV_PayPal::vwv_config_state( $state );
		if ( is_wp_error( $config ) ) {
			return $config;
		}
		$present = ! is_wp_error( self::vwv_credentials( $config['environment'], $config['credential_revision'] ) );
		return array(
			'enabled'            => $config['enabled'],
			'credential_present' => $present,
			'status'             => ! $config['enabled'] ? 'disabled' : ( ! $present ? 'configuration_required' : ( count( self::$vwv_bridge ) !== 3 ? 'integration_unavailable' : 'configured_unverified' ) ),
			'live_verified'      => false,
		);
	}

	/**
	 * Reads selected mappings using only the supplied candidate and pure domains.
	 *
	 * @since 1.0.0
	 * @param array $state Exact current candidate.
	 * @param int   $file Exact protected ID.
	 * @return array|WP_Error Commerce/paypal direct assignments or denial.
	 */
	public static function vwv_requirements( array $state, $file ) {
		if ( ! is_int( $file ) || $file < 1 ) {
			return self::vwv_candidate_error( 'file' );
		}
		$wc = VWV_Commerce::vwv_candidate_state( $state, $file );
		$pp = VWV_PayPal::vwv_candidate_state( $state, $file );
		if ( $wc instanceof WP_Error || $pp instanceof WP_Error ) {
			return $wc instanceof WP_Error ? $wc : $pp;
		}
		$commerce = $wc['config'];
		$paypal   = $pp['config'];
		$rule     = $wc['assignment'];
		$offer    = $pp['offer'];
		if ( ( $rule && ! $commerce['enabled'] ) || ( $offer && ! $paypal['enabled'] ) ) {
			return self::vwv_candidate_error( 'disabled_assignment' );
		}
		return array(
			'commerce'            => $rule,
			'paypal'              => $offer,
			'paypal_revision'     => $paypal['revision'],
			'credential_revision' => $paypal['credential_revision'],
		);
	}

	/**
	 * Verifies exact actual buyer/session ownership of an internal receipt.
	 *
	 * @since 1.0.0
	 * @param array  $state Current state.
	 * @param string $id Receipt correlation, never authority alone.
	 * @param array  $subject Actual native subject.
	 * @return array|WP_Error Private owned row or denial.
	 */
	private static function vwv_owned( array $state, $id, array $subject ) {
		$row = VWV_PayPal::vwv_receipt_state( $state, $id );
		return ! is_wp_error( $row ) && $row['user'] === $subject['user'] && hash_equals( $row['session'], $subject['session'] ) ? $row : self::vwv_error( 'receipt' );
	}

	/**
	 * Prepares real native order/payment facts outside every transaction.
	 *
	 * @since 1.0.0
	 * @param array $files Unique positive file IDs, at most one hundred.
	 * @param array $selected_receipts Optional file=>receipt selector, never authority.
	 * @return array|WP_Error Opaque context and bounded safe count, never payment proof.
	 */
	public static function vwv_prepare( array $files, array $selected_receipts = array() ) {
		return self::vwv_prepare_purpose( $files, $selected_receipts, 'delivery' );
	}

	/**
	 * Prepares assigned metadata candidates outside every admission transaction.
	 *
	 * Ordinary nonpurchasers remain hidden by Policy. Provider and setup failures
	 * remain explicit so a caller cannot advertise an incomplete library as empty.
	 *
	 * @since 1.0.0
	 * @param array $files Exact bounded native candidate IDs.
	 * @param array $selected_receipts Explicit current owned payment selections.
	 * @return true|WP_Error Prepared candidates or an explicit service failure.
	 */
	public static function vwv_prepare_access( array $files, array $selected_receipts = array() ) {
		if ( ! array_is_list( $files ) || count( $files ) > 5000 || count( array_unique( $files, SORT_REGULAR ) ) !== count( $files ) || array_diff( array_keys( $selected_receipts ), $files ) ) {
			return self::vwv_error( 'preparation' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$assigned = array();
		foreach ( $files as $file ) {
			if ( ! is_int( $file ) || $file < 1 ) {
				return self::vwv_error( 'preparation' );
			}
			$required = self::vwv_requirements( $state, $file );
			if ( is_wp_error( $required ) ) {
				return $required;
			}
			if ( $required['commerce'] || $required['paypal'] ) {
				$assigned[] = $file;
			} elseif ( array_key_exists( $file, $selected_receipts ) ) {
				return self::vwv_error( 'receipt_choice' );
			}
		}
		if ( ! $assigned || 0 === get_current_user_id() ) {
			return true;
		}
		foreach ( array_chunk( $assigned, 100 ) as $batch ) {
			$selected = array_intersect_key( $selected_receipts, array_flip( $batch ) );
			$prepared = self::vwv_prepare_purpose( $batch, $selected, 'delivery', true );
			if ( is_wp_error( $prepared ) ) {
				return $prepared;
			}
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		foreach ( $assigned as $file ) {
			$required = self::vwv_requirements( $state, $file );
			if ( is_wp_error( $required ) ) {
				return $required;
			}
			if ( false === ( self::$vwv_contexts['delivery'][ $file ] ?? null ) ) {
				continue;
			}
			$handle = self::vwv_prepared_context( $file );
			$result = $handle instanceof WP_Error ? $handle : self::vwv_limits_candidate( $state, $file, get_current_user_id(), $handle );
			if ( $result instanceof WP_Error ) {
				return $result;
			}
		}
		return true;
	}

	/**
	 * Prepares current native purchase prerequisites without PayPal paid proof.
	 *
	 * The private checkout purpose cannot authorize ordinary delivery budgets.
	 *
	 * @since 1.0.0
	 * @param int $file Current file with an enabled configured PayPal offer.
	 * @return array|WP_Error Bounded preparation receipt or safe denial.
	 */
	public static function vwv_prepare_checkout( int $file ) {
		return self::vwv_prepare_purpose( array( $file ), array(), 'checkout' );
	}

	/**
	 * Prepares one fixed server-owned purpose outside every metadata transaction.
	 *
	 * @since 1.0.0
	 * @param array  $files Exact selected file identities.
	 * @param array  $selected_receipts Explicit native delivery selections.
	 * @param string $purpose Fixed internal delivery or checkout purpose.
	 * @param bool   $partial Preserve ordinary metadata denials; default false.
	 * @return array|WP_Error Current request-local preparation receipt.
	 */
	private static function vwv_prepare_purpose( array $files, array $selected_receipts, $purpose, $partial = false ) {
		VWV_Commerce::vwv_prepare_candidate_errors();
		VWV_PayPal::vwv_prepare_candidate_errors();
		self::$vwv_candidate_message = __( 'Paid access requires current payment preparation and the same signed-in session.', 'vaultweave' );
		$subject                     = self::vwv_subject();
		$user                        = wp_get_current_user();
		$cookie                      = self::vwv_cookie();
		if ( is_wp_error( $subject ) || ! $user instanceof WP_User || ( $GLOBALS['current_user'] ?? null ) !== $user || $user->ID !== $subject['user'] || $cookie instanceof WP_Error || ! array_is_list( $files ) || ! $files || count( $files ) > 100 || count( array_unique( $files, SORT_REGULAR ) ) !== count( $files ) || array_diff( array_keys( $selected_receipts ), $files ) ) {
			return self::vwv_error( 'preparation' );
		}
		$started  = microtime( true );
		$deadline = (int) $started + 30;
		$prepared = array();
		foreach ( $files as $file ) {
			$state    = VWV_Admission::vwv_read();
			$required = is_wp_error( $state ) ? $state : self::vwv_requirements( $state, $file );
			if ( is_wp_error( $required ) || self::vwv_subject() !== $subject || microtime( true ) - $started > 25 ) {
				return self::vwv_error( 'preparation' );
			}
			if ( 'checkout' === $purpose ) {
				$config = VWV_PayPal::vwv_config_state( $state );
				if ( ! $required['paypal'] || is_wp_error( $config ) || '' === $required['credential_revision'] || is_wp_error( self::vwv_credentials( $config['environment'], $required['credential_revision'] ) ) ) {
					return self::vwv_error( 'configuration' );
				}
			}
			$budgets         = array();
			$expires         = array();
			$descriptors     = array(
				'commerce' => null,
				'paypal'   => null,
			);
			$paypal_proof    = '';
			$paypal_deadline = 0;
			if ( $required['commerce'] ) {
				$peer   = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
				$native = VWV_Commerce::vwv_limits( $state, $subject['user'], $file, array(), $peer );
				if ( is_wp_error( $native ) ) {
					if ( $partial && 'delivery' === $purpose && 'vwv_commerce_denied' === $native->get_error_code() ) {
						self::$vwv_contexts['delivery'][ $file ] = false;
						continue;
					}
					return $native;
				}
				$descriptors['commerce'] = $native;
				$budgets[]               = self::vwv_budget( $native );
				$expires[]               = $native['expires'];
			}
			$receipt = null;
			if ( $required['paypal'] && 'delivery' === $purpose ) {
				$choices = array();
				foreach ( $state['paypal']['receipts'] ?? array() as $id => $unused ) {
					$row = self::vwv_owned( $state, $id, $subject );
					if ( ! is_wp_error( $row ) && $row['file'] === $file && ! $row['revoked'] && 'paid' === $row['status'] && $row['config_revision'] === $required['paypal_revision'] && $row['offer_revision'] === $required['paypal']['revision'] && $row['offer'] === $required['paypal']['offer'] ) {
						$choices[ $id ] = $row;
					}
				}
				$id = $selected_receipts[ $file ] ?? ( 1 === count( $choices ) ? array_key_first( $choices ) : '' );
				if ( $partial && ! $choices && ! array_key_exists( $file, $selected_receipts ) ) {
					self::$vwv_contexts['delivery'][ $file ] = false;
					continue;
				}
				if ( ! is_string( $id ) || ! isset( $choices[ $id ] ) ) {
					return self::vwv_error( 'receipt_choice' );
				}
				$native         = VWV_PayPal::vwv_limits( $state, $subject['user'], $file );
				$known_deadline = 0;
				foreach ( self::$vwv_prepared as $known_handle => $known ) {
					if ( $known['subject'] === $subject && ( $known['files'][ $file ]['receipt']['id'] ?? null ) === $id && ! is_wp_error( self::vwv_limits_candidate( $state, $file, $subject['user'], $known_handle ) ) ) {
						$known_deadline  = $known['deadline'];
						$paypal_proof    = $known['files'][ $file ]['paypal_proof'] ?? '';
						$paypal_deadline = $known['files'][ $file ]['paypal_deadline'] ?? $known_deadline;
						break;
					}
				}
				if ( is_wp_error( $native ) || $native['receipt'] !== $id || $known_deadline <= time() + 3 ) {
					if ( ! is_callable( array( 'VWV_PayPal', 'vwv_access_proof' ) ) ) {
						return self::vwv_error( 'integration' );
					}
					$paypal_deadline = time() + 30;
					$verified        = VWV_PayPal::vwv_access_proof( $id );
					if ( is_wp_error( $verified ) || ! self::vwv_hex( $verified['proof'] ?? null, 64 ) ) {
						return is_wp_error( $verified ) ? $verified : self::vwv_error( 'proof' );
					}
					$paypal_proof = $verified['proof'];
					$state        = VWV_Admission::vwv_read();
					$native       = is_wp_error( $state ) ? $state : VWV_PayPal::vwv_limits( $state, $subject['user'], $file, array( 'proof' => $verified['proof'] ) );
				}
				if ( is_wp_error( $native ) || $native['receipt'] !== $id ) {
					return self::vwv_error( 'proof' );
				}
				if ( $known_deadline > time() + 3 ) {
					$deadline = min( $deadline, $known_deadline );
				}
				$descriptors['paypal'] = $native;
				$receipt               = self::vwv_owned( $state, $id, $subject );
				if ( is_wp_error( $receipt ) ) {
					return $receipt;
				}
				$budgets[] = self::vwv_budget( $native );
				$expires[] = $native['expires'];
			}
			$prepared[ $file ] = array(
				'native'          => $descriptors,
				'paypal_proof'    => $paypal_proof,
				'paypal_deadline' => $paypal_deadline,
				'requirements'    => $required,
				'credentials'     => 'checkout' === $purpose ? ( $state['payment_credentials'] ?? null ) : null,
				'receipt'         => $receipt,
				'budgets'         => $budgets,
				'expires'         => $expires,
			);
		}
		if ( self::vwv_subject() !== $subject || ! self::vwv_identity_matches(
			array(
				'native_user' => $user,
				'subject'     => $subject,
				'cookie'      => $cookie,
			)
		) || microtime( true ) - $started > 25 ) {
			return self::vwv_error( 'deadline' );
		}
		if ( $partial && ! $prepared ) {
			return array(
				'context' => '',
				'files'   => 0,
				'status'  => 'prepared',
			);
		}
		foreach ( self::$vwv_prepared as $key => $old ) {
			if ( $old['deadline'] <= time() ) {
				unset( self::$vwv_prepared[ $key ] );
			}
		}
		if ( count( self::$vwv_prepared ) >= 128 ) {
			return self::vwv_error( 'capacity' );
		}
		$handle                        = bin2hex( random_bytes( 32 ) );
		self::$vwv_prepared[ $handle ] = array(
			'purpose'     => $purpose,
			'subject'     => $subject,
			'native_user' => $user,
			'cookie'      => $cookie,
			'files'       => $prepared,
			'deadline'    => $deadline,
		);
		foreach ( $prepared as $file => $entry ) {
			$previous = self::$vwv_contexts[ $purpose ][ $file ] ?? null;
			$old      = is_string( $previous ) ? ( self::$vwv_prepared[ $previous ] ?? null ) : null;
			if ( false === $previous || ( is_array( $old ) && ( $old['subject'] !== $subject || ( $old['files'][ $file ]['receipt']['id'] ?? '' ) !== ( $entry['receipt']['id'] ?? '' ) ) ) ) {
				self::$vwv_contexts[ $purpose ][ $file ] = false;
			} else {
				self::$vwv_contexts[ $purpose ][ $file ] = $handle;
			}
		}
		return array(
			'context' => $handle,
			'files'   => count( $prepared ),
			'status'  => 'prepared',
		);
	}

	/**
	 * Refreshes one pinned stream context through actual native/provider checks.
	 *
	 * @since 1.0.0
	 * @param array  $files Exact complete current stream target set.
	 * @param array  $selected_receipts Exact original owned receipt selectors.
	 * @param string $context Existing stream context; empty prepares the first context.
	 * @return array|WP_Error Same genuine context or an invalidated stop condition.
	 */
	public static function vwv_refresh_stream( array $files, array $selected_receipts = array(), string $context = '' ) {
		if ( '' === $context ) {
			$result = self::vwv_prepare( $files, $selected_receipts );
			if ( is_wp_error( $result ) ) {
				return $result;
			}
			$context                                  = $result['context'];
			self::$vwv_prepared[ $context ]['stream'] = array(
				'files'    => $files,
				'selected' => $selected_receipts,
				'entries'  => self::vwv_stream_snapshot( self::$vwv_prepared[ $context ]['files'] ),
			);
			return $result;
		}
		$proof = self::$vwv_prepared[ $context ] ?? null;
		if ( ! is_array( $proof ) || 'delivery' !== $proof['purpose'] || ! isset( $proof['stream'] ) || $proof['stream']['files'] !== $files || $proof['stream']['selected'] !== $selected_receipts || $proof['deadline'] <= time() || ! self::vwv_identity_matches( $proof ) || self::vwv_subject() !== $proof['subject'] ) {
			return self::vwv_stream_stop( $context, self::vwv_error( 'stream_context' ) );
		}
		$started  = time();
		$deadline = $started + 30;
		$entries  = $proof['files'];
		foreach ( $entries as $file => $entry ) {
			$state   = VWV_Admission::vwv_read();
			$current = is_wp_error( $state ) ? $state : self::vwv_limits_candidate( $state, $file, $proof['subject']['user'], $context );
			if ( is_wp_error( $current ) ) {
				return self::vwv_stream_stop( $context, $current );
			}
			if ( $entry['requirements']['commerce'] ) {
				$peer   = isset( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
				$native = VWV_Commerce::vwv_limits( $state, $proof['subject']['user'], $file, array(), $peer );
				if ( is_wp_error( $native ) || $native !== $entry['native']['commerce'] ) {
					return self::vwv_stream_stop( $context, is_wp_error( $native ) ? $native : self::vwv_error( 'stream_purchase' ) );
				}
			}
			if ( $entry['receipt'] ) {
				if ( $entry['paypal_deadline'] <= time() + 10 ) {
					$remote_deadline = time() + 30;
					$verified        = VWV_PayPal::vwv_access_proof( $entry['receipt']['id'] );
					if ( is_wp_error( $verified ) || ! self::vwv_hex( $verified['proof'] ?? null, 64 ) ) {
						return self::vwv_stream_stop( $context, is_wp_error( $verified ) ? $verified : self::vwv_error( 'stream_proof' ) );
					}
					$entry['paypal_proof']    = $verified['proof'];
					$entry['paypal_deadline'] = $remote_deadline;
					$state                    = VWV_Admission::vwv_read();
				}
				$native  = is_wp_error( $state ) ? $state : VWV_PayPal::vwv_limits( $state, $proof['subject']['user'], $file, array( 'proof' => $entry['paypal_proof'] ) );
				$receipt = is_wp_error( $state ) ? $state : self::vwv_owned( $state, $entry['receipt']['id'], $proof['subject'] );
				if ( is_wp_error( $native ) || is_wp_error( $receipt ) || $native !== $entry['native']['paypal'] ) {
					return self::vwv_stream_stop( $context, self::vwv_error( 'stream_payment' ) );
				}
				$entry['receipt'] = $receipt;
				$deadline         = min( $deadline, $entry['paypal_deadline'] );
			}
			$entries[ $file ] = $entry;
		}
		if ( $proof['deadline'] <= time() || $deadline <= time() || ! self::vwv_identity_matches( $proof ) || self::vwv_subject() !== $proof['subject'] || self::vwv_stream_snapshot( $entries ) !== $proof['stream']['entries'] ) {
			return self::vwv_stream_stop( $context, self::vwv_error( 'stream_changed' ) );
		}
		self::$vwv_prepared[ $context ]['files'] = $entries;
		foreach ( $entries as $file => $unused ) {
			$state   = VWV_Admission::vwv_read();
			$current = is_wp_error( $state ) ? $state : self::vwv_limits_candidate( $state, $file, $proof['subject']['user'], $context );
			if ( is_wp_error( $current ) ) {
				return self::vwv_stream_stop( $context, $current );
			}
		}
		if ( $proof['deadline'] <= time() || $deadline <= time() || ! self::vwv_identity_matches( $proof ) || self::vwv_subject() !== $proof['subject'] ) {
			return self::vwv_stream_stop( $context, self::vwv_error( 'stream_deadline' ) );
		}
		self::$vwv_prepared[ $context ]['deadline'] = $deadline;
		return array(
			'context' => $context,
			'files'   => count( $entries ),
			'status'  => 'prepared',
		);
	}

	/**
	 * Selects immutable business facts without changing provider proof state.
	 *
	 * @since 1.0.0
	 * @param array $entries Genuine prepared entries.
	 * @return array Sticky purchase/configuration/receipt identities.
	 */
	private static function vwv_stream_snapshot( array $entries ) {
		foreach ( $entries as &$entry ) {
			unset( $entry['paypal_proof'], $entry['paypal_deadline'] );
			if ( is_array( $entry['receipt'] ) ) {
				unset( $entry['receipt']['verified'], $entry['receipt']['fulfilled'], $entry['receipt']['failure'], $entry['receipt']['delivery'] );
			}
		}
		unset( $entry );
		return $entries;
	}

	/**
	 * Invalidates a failed context without issuing any replacement authority.
	 *
	 * @since 1.0.0
	 * @param string   $context Existing context identifier.
	 * @param WP_Error $error Actual current failure.
	 * @return WP_Error Original failure.
	 */
	private static function vwv_stream_stop( string $context, WP_Error $error ) {
		if ( isset( self::$vwv_prepared[ $context ] ) ) {
			self::$vwv_prepared[ $context ]['deadline'] = 0;
		}
		return $error;
	}

	/**
	 * Normalizes only the existing Admission budget vocabulary.
	 *
	 * @since 1.0.0
	 * @param array $descriptor Current domain facts.
	 * @return array Normalized existing quota scope.
	 */
	private static function vwv_budget( array $descriptor ) {
		return array_intersect_key( $descriptor, array_flip( array( 'key', 'count', 'bytes', 'period', 'concurrent' ) ) );
	}

	/**
	 * Validates only supplied candidate arrays and genuine prepared evidence.
	 *
	 * This method invokes no hook, callback, native provider, Admission read,
	 * secret resolver, HTTP or persistence. Main retains actual session checks.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact Admission candidate.
	 * @param int    $file Exact selected file.
	 * @param int    $user Already authenticated current account.
	 * @param string $context Genuine request-local preparation capability.
	 * @return array|WP_Error Existing deduplicated budget descriptors or denial.
	 */
	public static function vwv_limits_candidate( array $state, $file, $user, $context ) {
		$entry = self::vwv_candidate( $state, $file, $user, $context, 'delivery' );
		return $entry instanceof WP_Error ? $entry : $entry['budgets'];
	}

	/**
	 * Rechecks only genuine prepared checkout prerequisites in the current state.
	 *
	 * This callback-free result never authorizes byte admission or paid fulfillment.
	 *
	 * @since 1.0.0
	 * @param array $state Exact current Admission candidate.
	 * @param int   $file Configured current PayPal file.
	 * @param int   $user Actual current native recipient.
	 * @return true|WP_Error Current checkout prerequisite proof or safe denial.
	 */
	public static function vwv_checkout_candidate( array $state, int $file, int $user ) {
		$context = self::$vwv_contexts['checkout'][ $file ] ?? false;
		$entry   = self::vwv_candidate( $state, $file, $user, $context, 'checkout' );
		return $entry instanceof WP_Error ? $entry : true;
	}

	/**
	 * Validates the original prepared identity, purpose, requirements and deadline.
	 *
	 * @since 1.0.0
	 * @param array  $state Exact supplied current state.
	 * @param int    $file Exact file identity.
	 * @param int    $user Actual current native recipient.
	 * @param mixed  $context Private request-local handle.
	 * @param string $purpose Fixed internal purpose.
	 * @return array|WP_Error Validated file preparation entry or callback-free denial.
	 */
	private static function vwv_candidate( array $state, $file, $user, $context, $purpose ) {
		if ( ! is_int( $file ) || 1 > $file || ! is_int( $user ) || 1 > $user ) {
			return self::vwv_candidate_error( 'identity' );
		}
		$proof = self::vwv_hex( $context, 64 ) ? ( self::$vwv_prepared[ $context ] ?? null ) : null;
		if ( ! is_array( $proof ) || $proof['purpose'] !== $purpose || ( self::$vwv_contexts[ $purpose ][ $file ] ?? false ) !== $context || ! self::vwv_identity_matches( $proof ) ) {
			return self::vwv_candidate_error( 'identity' );
		}
		$required = self::vwv_requirements( $state, $file );
		if ( ! is_array( $proof ) || $required instanceof WP_Error || $proof['deadline'] <= time() || $proof['subject']['user'] !== $user || ! isset( $proof['files'][ $file ] ) || $proof['files'][ $file ]['requirements'] !== $required ) {
			return self::vwv_candidate_error( 'candidate' );
		}
		if ( 'checkout' === $purpose && ( ! $required['paypal'] || '' === $required['credential_revision'] || ! is_array( $proof['files'][ $file ]['credentials'] ) || ( $state['payment_credentials'] ?? null ) !== $proof['files'][ $file ]['credentials'] ) ) {
			return self::vwv_candidate_error( 'configuration' );
		}
		foreach ( $proof['files'][ $file ]['expires'] as $expiry ) {
			if ( $expiry && time() >= $expiry ) {
				return self::vwv_candidate_error( 'expired' );
			}
		}
		$row = $proof['files'][ $file ]['receipt'];
		if ( null !== $row ) {
			$read = VWV_PayPal::vwv_candidate_state( $state, $file, $row['id'] );
			if ( $read instanceof WP_Error ) {
				return $read;
			}
			$current = $read['receipt'];
			foreach ( array( 'fulfilled', 'failure', 'delivery' ) as $key ) {
				unset( $current[ $key ], $row[ $key ] );
			}
			if ( $current !== $row || $current['revoked'] || 'paid' !== $current['status'] || ( $current['offer']['expires_after'] && time() >= $current['paid'] + $current['offer']['expires_after'] ) ) {
				return self::vwv_candidate_error( 'candidate' );
			}
		}
		return $proof['files'][ $file ];
	}

	/**
	 * Performs actual checkout-only Policy before showing an unpaid offer.
	 *
	 * @since 1.0.0
	 * @param int $file Exact configured target.
	 * @return array|WP_Error Private safe checkout DTO; no byte authority.
	 */
	public static function vwv_checkout( $file ) {
		$subject = self::vwv_subject();
		$state   = VWV_Admission::vwv_read();
		if ( is_wp_error( $subject ) || is_wp_error( $state ) || ! is_int( $file ) || $file < 1 || count( self::$vwv_bridge ) !== 3 ) {
			return self::vwv_error( 'checkout_bridge' );
		}
		$prepared = self::vwv_prepare_checkout( $file );
		$state    = is_wp_error( $prepared ) ? $prepared : VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$allowed = call_user_func( self::$vwv_bridge[0], $state, $file, $subject['user'] );
		if ( true !== $allowed || self::vwv_subject() !== $subject ) {
			return is_wp_error( $allowed ) ? $allowed : self::vwv_error( 'checkout_policy' );
		}
		$config = VWV_PayPal::vwv_config_state( $state );
		$offer  = VWV_PayPal::vwv_offer_state( $state, $file );
		if ( is_wp_error( $config ) || is_wp_error( $offer ) || ! $config['enabled'] || ! $offer ) {
			return self::vwv_error( 'configuration' );
		}
		$credentials = self::vwv_credentials( $config['environment'], $config['credential_revision'] );
		if ( is_wp_error( $credentials ) ) {
			return $credentials;
		}
		return array(
			'file'            => $file,
			'offer'           => $offer['offer'],
			'revision'        => $offer['revision'],
			'config_revision' => $config['revision'],
			'client_id'       => $credentials['client_id'],
			'request_id'      => self::vwv_request_key( $state, $file, $subject ),
			'receipts'        => self::vwv_receipts( $state, $file, $subject ),
		);
	}

	/**
	 * Lists only this actual buyer's current-session correlations, without secrets.
	 *
	 * @since 1.0.0
	 * @param array $state Supplied current state.
	 * @param int   $file Exact target.
	 * @param array $subject Actual native identity.
	 * @return array Safe receipt correlations, bounded by the existing ledger.
	 */
	private static function vwv_receipts( array $state, $file, array $subject ) {
		$rows = array();
		foreach ( $state['paypal']['receipts'] ?? array() as $id => $unused ) {
			$row = self::vwv_owned( $state, $id, $subject );
			if ( ! is_wp_error( $row ) && $row['file'] === $file && ( $state['paypal']['revision'] ?? null ) === $row['config_revision'] && ( $state['paypal']['offers'][ $file ]['revision'] ?? null ) === $row['offer_revision'] ) {
				$rows[] = array(
					'receipt' => $id,
					'order'   => $row['order'],
					'status'  => $row['status'],
				);
			}
		}
		return $rows;
	}

	/**
	 * Derives a reproducible same-operation create key without another ledger.
	 *
	 * Pending rows are excluded, so losing a create response keeps the same key.
	 * A completed payment changes the anchor only for explicit further purchase.
	 *
	 * @since 1.0.0
	 * @param array $state Exact state.
	 * @param int   $file Current file.
	 * @param array $subject Actual account/session.
	 * @return string HMAC idempotency input, never payment authority.
	 */
	private static function vwv_request_key( array $state, $file, array $subject ) {
		$terminal = array();
		foreach ( self::vwv_receipts( $state, $file, $subject ) as $row ) {
			if ( in_array( $row['status'], array( 'paid', 'revoked' ), true ) ) {
				$terminal[] = $row['receipt'];
			}
		}
		sort( $terminal, SORT_STRING );
		return hash_hmac( 'sha256', wp_json_encode( array( 'create', $subject, $file, $state['paypal']['revision'], $state['paypal']['offers'][ $file ]['revision'], $terminal ) ), wp_salt( 'auth' ) );
	}

	/**
	 * Creates only the actual current buyer's server-priced native order.
	 *
	 * @since 1.0.0
	 * @param int    $file Exact file.
	 * @param string $request_id Exact current server-derived idempotency input.
	 * @param bool   $another Explicit deliberate further purchase, default false.
	 * @return array|WP_Error Safe order correlation or denial.
	 */
	public static function vwv_create( $file, $request_id, $another = false ) {
		$checkout = self::vwv_checkout( $file );
		if ( is_wp_error( $checkout ) || ! is_bool( $another ) || ! self::vwv_hex( $request_id, 64 ) || ! hash_equals( $checkout['request_id'], $request_id ) ) {
			return is_wp_error( $checkout ) ? $checkout : self::vwv_error( 'request' );
		}
		$subject  = self::vwv_subject();
		$state    = VWV_Admission::vwv_read();
		$retained = is_wp_error( $subject ) || is_wp_error( $state ) ? self::vwv_error( 'receipt_history' ) : self::vwv_retained_create( $state, $file, $subject, $request_id );
		if ( is_wp_error( $retained ) ) {
			return $retained;
		}
		$pending = 0;
		foreach ( $checkout['receipts'] as $row ) {
			if ( 'paid' === $row['status'] && ! $another ) {
				return self::vwv_error( 'existing_payment' );
			}
			if ( ! in_array( $row['status'], array( 'paid', 'revoked' ), true ) ) {
				++$pending;
				$subject  = self::vwv_subject();
				$expected = hash( 'sha256', $subject['user'] . ':' . $subject['session'] . ':' . $file . ':' . $request_id );
				if ( $row['receipt'] !== $expected ) {
					return self::vwv_error( 'unknown_create' );
				}
			}
		}
		return $pending > 1 ? self::vwv_error( 'receipt_choice' ) : VWV_PayPal::vwv_create( $file, $request_id );
	}


	/**
	 * Refuses a new key while any retained same-account operation is unresolved.
	 *
	 * This preflight never grants another session recovery authority. The native
	 * provider receipt CAS remains the final creation transaction.
	 *
	 * @since 1.0.0
	 * @param array  $state Current retained payment state.
	 * @param int    $file Current file.
	 * @param array  $subject Actual authenticated account/session.
	 * @param string $request_id Current server-derived create key.
	 * @return true|WP_Error Safe same-key recovery or explicit uncertainty.
	 */
	private static function vwv_retained_create( array $state, $file, array $subject, $request_id ) {
		$expected = hash( 'sha256', $subject['user'] . ':' . $subject['session'] . ':' . $file . ':' . $request_id );
		foreach ( $state['paypal']['receipts'] ?? array() as $id => $unused ) {
			$row = VWV_PayPal::vwv_receipt_state( $state, $id );
			if ( is_wp_error( $row ) ) {
				return self::vwv_error( 'receipt_history' );
			}
			if ( $row['user'] !== $subject['user'] || $row['file'] !== $file || in_array( $row['status'], array( 'paid', 'revoked' ), true ) ) {
				continue;
			}
			if ( $id !== $expected || $row['session'] !== $subject['session'] || $row['config_revision'] !== $state['paypal']['revision'] || $row['offer_revision'] !== $state['paypal']['offers'][ $file ]['revision'] || $row['offer'] !== $state['paypal']['offers'][ $file ]['offer'] ) {
				return self::vwv_error( 'unknown_create' );
			}
		}
		return true;
	}

	/**
	 * Checks current native subject and checkout constraints before receipt work.
	 *
	 * @since 1.0.0
	 * @param string $id Private receipt correlation.
	 * @return array|WP_Error Current owned receipt, never public state.
	 */
	private static function vwv_customer_row( $id ) {
		$subject = self::vwv_subject();
		$state   = VWV_Admission::vwv_read();
		$row     = is_wp_error( $subject ) || is_wp_error( $state ) ? self::vwv_error( 'account' ) : self::vwv_owned( $state, $id, $subject );
		if ( is_wp_error( $row ) ) {
			return $row;
		}
		$checkout = self::vwv_checkout( $row['file'] );
		return is_wp_error( $checkout ) || $checkout['revision'] !== $row['offer_revision'] || $checkout['config_revision'] !== $row['config_revision'] ? self::vwv_error( 'checkout_changed' ) : $row;
	}

	/**
	 * Captures only a genuine exact receipt/order after current account checks.
	 *
	 * @since 1.0.0
	 * @param string $id Current owned receipt.
	 * @param string $order Native browser correlation; not paid evidence.
	 * @return array|WP_Error Safe status or failure, never a private proof.
	 */
	public static function vwv_capture( $id, $order ) {
		$row = self::vwv_customer_row( $id );
		if ( is_wp_error( $row ) || ! is_string( $order ) || '' === $order || $row['order'] !== $order ) {
			return self::vwv_error( 'order' );
		}
		$result = VWV_PayPal::vwv_capture( $id );
		return is_wp_error( $result ) ? $result : self::vwv_safe_result( $id );
	}

	/**
	 * Reconciles the same owned operation without a new charge or capture key.
	 *
	 * @since 1.0.0
	 * @param string $id Exact owned receipt.
	 * @return array|WP_Error Safe genuine result or retry condition.
	 */
	public static function vwv_reconcile( $id ) {
		$row = self::vwv_customer_row( $id );
		if ( is_wp_error( $row ) || '' === $row['order'] ) {
			return self::vwv_error( 'unknown_create' );
		}
		$result = VWV_PayPal::vwv_reconcile( $id );
		return is_wp_error( $result ) ? $result : self::vwv_safe_result( $id );
	}

	/**
	 * Returns status only; no private handle, sealed box, token or URL.
	 *
	 * @since 1.0.0
	 * @param string $id Verified owned receipt.
	 * @return array|WP_Error Safe actual persisted status.
	 */
	private static function vwv_safe_result( $id ) {
		$subject = self::vwv_subject();
		$state   = VWV_Admission::vwv_read();
		$row     = is_wp_error( $subject ) || is_wp_error( $state ) ? self::vwv_error( 'account' ) : self::vwv_owned( $state, $id, $subject );
		return is_wp_error( $row ) ? $row : array(
			'receipt'   => $id,
			'status'    => $row['status'],
			'fulfilled' => 'grant' === $row['fulfilled'] && 'completed' === ( $row['delivery']['status'] ?? null ) && ! $row['revoked'],
		);
	}

	/**
	 * Composes only an actual domain-minted fulfillment capability and real output.
	 *
	 * @since 1.0.0
	 * @param array  $receipt Genuine internal callback row with action.
	 * @param string $handle Current domain capability, never browser data.
	 * @return true|WP_Error Genuine completed evidence or explicit incomplete effect.
	 */
	public static function vwv_fulfill( array $receipt, $handle ) {
		$state  = VWV_Admission::vwv_read();
		$action = $receipt['action'] ?? '';
		$proof  = is_wp_error( $state ) ? $state : VWV_PayPal::vwv_fulfillment_candidate( $state, $handle, $action );
		if ( is_wp_error( $proof ) || ( $receipt['id'] ?? null ) !== $proof['receipt']['id'] || count( self::$vwv_bridge ) !== 3 ) {
			return self::vwv_error( 'native_bridge' );
		}
		$result = call_user_func( self::$vwv_bridge[1], $receipt, $handle );
		if ( true !== $result ) {
			return is_wp_error( $result ) ? $result : self::vwv_error( 'native_effect' );
		}
		$current  = VWV_Admission::vwv_read();
		$evidence = is_wp_error( $current ) ? $current : VWV_PayPal::vwv_delivery_evidence( $current, $handle, $action );
		return is_wp_error( $evidence ) ? $evidence : true;
	}

	/**
	 * Seals an actual native link secret for a genuine current publication effect.
	 *
	 * @since 1.0.0
	 * @param array  $state Current prevalidated native publication candidate.
	 * @param string $handle Genuine current fulfillment capability.
	 * @param int    $grant Actual prevalidated native link ID.
	 * @param string $token Actual native link secret, never caller authority.
	 * @return string|WP_Error Purpose-bound box; main still proves native publication.
	 */
	public static function vwv_wrap_link( array $state, $handle, $grant, $token ) {
		$proof = VWV_PayPal::vwv_fulfillment_candidate( $state, $handle, 'grant' );
		if ( is_wp_error( $proof ) || ! is_int( $grant ) || $grant < 1 || ! is_string( $token ) || strlen( $token ) < 16 || strlen( $token ) > 1024 ) {
			return self::vwv_error( 'native_secret' );
		}
		return self::vwv_seal( $token, 'paypal-link', self::vwv_link_binding( $proof['receipt'], $grant ) );
	}

	/**
	 * Binds private link ciphertext to the exact paid operation and subject.
	 *
	 * @since 1.0.0
	 * @param array $row Real verified payment row.
	 * @param int   $grant Exact native grant ID.
	 * @return array Immutable associated data.
	 */
	private static function vwv_link_binding( array $row, $grant ) {
		return array( $row['id'], $row['file'], $row['user'], $row['offer_revision'], $row['config_revision'], $grant, hash( 'sha256', $row['id'] . ':' . $row['file'] . ':' . $row['user'] . ':' . $row['offer_revision'] . ':grant' ) );
	}

	/**
	 * Opens an authenticated native publication under a genuine current handle.
	 *
	 * This outside-transaction reader creates no grant or delivery authority.
	 *
	 * @since 1.0.0
	 * @param array  $state Current exact supplied payment state.
	 * @param string $handle Genuine domain fulfillment capability.
	 * @param int    $grant Existing native publication identifier.
	 * @param string $box Exact locally stored authenticated ciphertext.
	 * @return string|WP_Error Native token or safe publication failure.
	 */
	public static function vwv_open_link( array $state, string $handle, int $grant, string $box ) {
		$proof = VWV_PayPal::vwv_fulfillment_state( $state, $handle, 'grant' );
		if ( is_wp_error( $proof ) ) {
			$proof = VWV_PayPal::vwv_fulfillment_state( $state, $handle, 'revoke' );
		}
		if ( is_wp_error( $proof ) || $grant < 1 ) {
			return self::vwv_error( 'native_secret' );
		}
		return self::vwv_open( $box, 'paypal-link', self::vwv_link_binding( $proof['receipt'], $grant ) );
	}

	/**
	 * Opens only an authenticated current buyer's actual completed private result.
	 *
	 * @since 1.0.0
	 * @param string $id Owned receipt; possession alone never permits result access.
	 * @return array|WP_Error Private grant/html only, never ordinary REST JSON.
	 */
	public static function vwv_result( $id ) {
		$row = self::vwv_customer_row( $id );
		if ( is_wp_error( $row ) ) {
			return $row;
		}
		$prepared = self::vwv_prepare( array( $row['file'] ), array( $row['file'] => $id ) );
		$state    = VWV_Admission::vwv_read();
		$subject  = self::vwv_subject();
		$row      = is_wp_error( $state ) || is_wp_error( $subject ) ? self::vwv_error( 'account' ) : self::vwv_owned( $state, $id, $subject );
		if ( is_wp_error( $prepared ) || is_wp_error( $row ) || $row['revoked'] || 'completed' !== ( $row['delivery']['status'] ?? null ) || 'grant' !== ( $row['delivery']['action'] ?? null ) ) {
			return self::vwv_error( 'result' );
		}
		$grant = $state['grants'][ $row['delivery']['grant'] ] ?? null;
		if ( ! is_array( $grant ) || ( $grant['revoked'] ?? true ) || ( $grant['paypal']['receipt'] ?? null ) !== $id || ! hash_equals( $row['delivery']['fingerprint'], VWV_PayPal::vwv_grant_fingerprint( $grant ) ) ) {
			return self::vwv_error( 'result' );
		}
		$token = self::vwv_open( $row['delivery']['secret'], 'paypal-link', self::vwv_link_binding( $row, $row['delivery']['grant'] ) );
		if ( is_wp_error( $token ) ) {
			return $token;
		}
		$result = call_user_func( self::$vwv_bridge[2], $row, $grant, $token );
		return is_array( $result ) && 2 === count( $result ) && ( $result['grant'] ?? null ) === $row['delivery']['grant'] && is_string( $result['html'] ?? null ) ? $result : self::vwv_error( 'native_result' );
	}

	/**
	 * Forwards only bounded actual provider-signed data to the existing verifier.
	 *
	 * @since 1.0.0
	 * @param string $raw Exact native raw request body.
	 * @param array  $headers Native PayPal transmission headers.
	 * @return array|WP_Error Actual signature/binding/effect outcome.
	 */
	public static function vwv_webhook( $raw, array $headers ) {
		return is_string( $raw ) && strlen( $raw ) <= 65536 ? VWV_PayPal::vwv_webhook( $raw, $headers ) : self::vwv_error( 'webhook' );
	}
	/**
	 * Prepares only missing current-buyer facts for named outer consumers.
	 *
	 * Native/provider work occurs outside metadata transactions. Valid delivery
	 * proofs retain their original receipt selection and deadline.
	 *
	 * @since 1.0.0
	 * @param int[] $files Unique candidate file IDs, at most 5,000.
	 * @return true|WP_Error True permits subsequent Policy checks, not file access.
	 */
	public static function vwv_prepare_consumer( array $files ) {
		if ( ! array_is_list( $files ) || count( $files ) > 5000 || count( array_unique( $files, SORT_REGULAR ) ) !== count( $files ) ) {
			return self::vwv_error( 'preparation' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$actor   = get_current_user_id();
		$missing = array();
		foreach ( $files as $file ) {
			if ( ! is_int( $file ) || $file < 1 ) {
				return self::vwv_error( 'preparation' );
			}
			$required = self::vwv_requirements( $state, $file );
			if ( $required instanceof WP_Error ) {
				return $required;
			}
			if ( ! $required['commerce'] && ! $required['paypal'] ) {
				continue;
			}
			if ( false === ( self::$vwv_contexts['delivery'][ $file ] ?? null ) ) {
				continue;
			}
			$handle = self::vwv_prepared_context( $file );
			$proof  = $handle instanceof WP_Error ? $handle : self::vwv_limits_candidate( $state, $file, $actor, $handle );
			if ( $proof instanceof WP_Error ) {
				$missing[] = $file;
			}
		}
		if ( $missing ) {
			$prepared = self::vwv_prepare_access( $missing );
			if ( is_wp_error( $prepared ) ) {
				return $prepared;
			}
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) || get_current_user_id() !== $actor ) {
			return is_wp_error( $state ) ? $state : self::vwv_error( 'identity' );
		}
		foreach ( $files as $file ) {
			$required = self::vwv_requirements( $state, $file );
			if ( $required instanceof WP_Error ) {
				return $required;
			}
			if ( ! $required['commerce'] && ! $required['paypal'] ) {
				continue;
			}
			if ( 0 === $actor || false === ( self::$vwv_contexts['delivery'][ $file ] ?? null ) ) {
				continue;
			}
			$handle = self::vwv_prepared_context( $file );
			$proof  = $handle instanceof WP_Error ? $handle : self::vwv_limits_candidate( $state, $file, $actor, $handle );
			if ( $proof instanceof WP_Error ) {
				return $proof;
			}
		}
		return true;
	}
}
