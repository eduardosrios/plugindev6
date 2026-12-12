<?php
/**
 * Reviewed AI controls and authorized semantic-library composition.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

use WordPress\AiClient\AiClient;
use WordPress\AiClient\Providers\Http\DTO\ApiKeyRequestAuthentication;

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Composes native AI services without owning credentials or access policy.
 *
 * @since 1.0.0
 */
final class VWV_AI_UI {

	/**
	 * Connector names shared by Integrations and dashboard setup notices.
	 *
	 * @since 1.0.0
	 * @var array<int, string>
	 */
	private const VWV_PROVIDERS = array(
		51 => 'OpenAI',
		52 => 'Anthropic',
		53 => 'Gemini',
	);

	/**
	 * Independent trusted stopped-worker verification from main bootstrap.
	 *
	 * @since 1.0.0
	 * @var callable|null
	 */
	private static $vwv_recovery = null;

	/**
	 * Registers only actual scoped owned surfaces and controllers.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_filter( 'vwv_ai_configuration', array( __CLASS__, 'vwv_configuration' ), 20, 2 );
		add_action( 'vwv_admin_integrations', array( __CLASS__, 'vwv_integrations' ) );
		add_action( 'vwv_admin_file_integrations', array( __CLASS__, 'vwv_file' ) );
		add_action( 'admin_notices', array( __CLASS__, 'vwv_notices' ) );
		add_action( 'wp_ajax_vwv_ai_ui', array( __CLASS__, 'vwv_ajax' ) );
		add_shortcode( 'vaultweave_semantic_library', array( __CLASS__, 'vwv_shortcode' ) );
	}

	/**
	 * Installs independently trusted worker-quiescence verification.
	 *
	 * @since 1.0.0
	 * @param callable $verify Receives exact claim, returning boolean true only after verification.
	 * @return void
	 */
	public static function vwv_set_recovery( callable $verify ) {
		self::$vwv_recovery = $verify;
	}

	/**
	 * Makes a nondisclosing controller error.
	 *
	 * @since 1.0.0
	 * @param string $code Stable category.
	 * @return WP_Error Safe customer error.
	 */
	private static function vwv_error( $code ) {
		$message = __( 'The AI action was not applied. Reload its current settings and source, then review a new suggestion.', 'vaultweave' );
		if ( in_array( $code, array( 'review_required', 'busy_or_replayed', 'claim', 'worker_not_verified' ), true ) ) {
			$message = __( 'This suggestion was already used or an apply operation needs review. Its target may have changed. Do not repeat it. An administrator must verify the actual target and that the previous worker stopped before recovering the retained claim.', 'vaultweave' );
		}
		return new WP_Error( 'vwv_ai_ui_' . $code, $message );
	}

	/**
	 * Reads a bounded private namespace without changing unrelated state.
	 *
	 * @since 1.0.0
	 * @param array|null $state Optional current Admission candidate.
	 * @return array|WP_Error Exact private state.
	 */
	private static function vwv_state( $state = null ) {
		$state = null === $state ? VWV_Admission::vwv_read() : $state;
		if ( is_wp_error( $state ) || ! is_array( $state ) ) {
			return self::vwv_error( 'state' );
		}
		$value = $state['ai_ui'] ?? array(
			'schema'    => 1,
			'revision'  => 1,
			'providers' => array(),
			'receipts'  => array(),
			'lease'     => array(),
		);
		if ( ! is_array( $value ) || array_keys( $value ) !== array( 'schema', 'revision', 'providers', 'receipts', 'lease' ) || 1 !== $value['schema'] || ! is_int( $value['revision'] ) || $value['revision'] < 1 || $value['revision'] >= PHP_INT_MAX || ! is_array( $value['providers'] ) || array_diff( array_keys( $value['providers'] ), array( 51, 52, 53 ) ) || ! is_array( $value['receipts'] ) || count( $value['receipts'] ) > 128 || ! is_array( $value['lease'] ) || strlen( wp_json_encode( $value ) ) > 262144 ) {
			return self::vwv_error( 'state' );
		}
		foreach ( $value['providers'] as $provider => $config ) {
			if ( ! is_array( $config ) || is_wp_error( self::vwv_validate_configuration( $provider, $config ) ) ) {
				return self::vwv_error( 'state' );
			}
		}
		foreach ( $value['receipts'] as $key => $receipt ) {
			if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{64}$/D', $key ) || ! is_array( $receipt ) || array_keys( $receipt ) !== array( 'claim', 'status', 'actor', 'session', 'target', 'result', 'expires' ) || ! is_int( $receipt['expires'] ) || $receipt['expires'] < 1 || ! is_string( $receipt['claim'] ) || ! preg_match( '/^[a-f0-9]{32}$/D', $receipt['claim'] ) || ! in_array( $receipt['status'], array( 'working', 'done', 'review_required' ), true ) || ! is_int( $receipt['actor'] ) || $receipt['actor'] < 1 || ! is_string( $receipt['session'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $receipt['session'] ) || ! is_string( $receipt['target'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $receipt['target'] ) || ! is_string( $receipt['result'] ) || ( '' !== $receipt['result'] && ! preg_match( '/^[a-f0-9]{64}$/D', $receipt['result'] ) ) ) {
				return self::vwv_error( 'state' );
			}
		}
		if ( $value['lease'] && ( array_keys( $value['lease'] ) !== array( 'key', 'claim' ) || ! is_string( $value['lease']['key'] ) || ! isset( $value['receipts'][ $value['lease']['key'] ] ) || $value['receipts'][ $value['lease']['key'] ]['claim'] !== $value['lease']['claim'] || 'working' !== $value['receipts'][ $value['lease']['key'] ]['status'] ) ) {
			return self::vwv_error( 'state' );
		}
		return $value;
	}

	/**
	 * Validates only the exact nonsecret provider configuration schema.
	 *
	 * @since 1.0.0
	 * @param int   $provider Approved provider number.
	 * @param array $config Complete nonsecret configuration.
	 * @return array|WP_Error Strict configuration.
	 */
	private static function vwv_validate_configuration( $provider, array $config ) {
		$defaults = VWV_AI::vwv_defaults();
		unset( $defaults['credential_configured'] );
		if ( ! in_array( $provider, array( 51, 52, 53 ), true ) || array_diff( array_keys( $config ), array_keys( $defaults ) ) || array_diff( array_keys( $defaults ), array_keys( $config ) ) ) {
			return self::vwv_error( 'configuration' );
		}
		foreach ( array( 'drafts', 'embeddings', 'answers', 'mask', 'confidential' ) as $key ) {
			if ( ! is_bool( $config[ $key ] ) ) {
				return self::vwv_error( 'configuration' );
			}
		}
		foreach ( array( 'model', 'embedding_model', 'workspace' ) as $key ) {
			if ( ! is_string( $config[ $key ] ) || ( '' !== $config[ $key ] && ! preg_match( '/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/D', $config[ $key ] ) ) ) {
				return self::vwv_error( 'configuration' );
			}
		}
		if ( ! is_int( $config['revision'] ) || $config['revision'] < 1 || ! is_int( $config['dimension'] ) || $config['dimension'] < 0 || $config['dimension'] > 8192 || ! is_int( $config['max_tokens'] ) || $config['max_tokens'] < 128 || $config['max_tokens'] > 4096 || ( 51 !== $provider && $config['embeddings'] ) || ( 53 === $provider && $config['answers'] ) || ( $config['embeddings'] && ( '' === $config['embedding_model'] || 0 === $config['dimension'] ) ) || ( ( $config['drafts'] || $config['answers'] ) && '' === $config['model'] ) ) {
			return self::vwv_error( 'configuration' );
		}
		return $config;
	}

	/**
	 * Supplies native settings and observes native credentials without discovery.
	 *
	 * @since 1.0.0
	 * @param array $defaults Original module defaults.
	 * @param int   $provider Approved provider number.
	 * @return array Strict native AI configuration.
	 */
	public static function vwv_configuration( array $defaults, $provider ) {
		$state = self::vwv_state();
		if ( is_wp_error( $state ) ) {
			return array();
		}
		$config = $state['providers'][ $provider ] ?? null;
		if ( null === $config ) {
			return $defaults;
		}
		$config['credential_configured'] = false;
		$providers                       = array(
			51 => 'openai',
			52 => 'anthropic',
			53 => 'google',
		);
		try {
			if ( isset( $providers[ $provider ] ) && class_exists( AiClient::class ) ) {
				$registry = AiClient::defaultRegistry();
				if ( $registry->hasProvider( $providers[ $provider ] ) ) {
					$authentication                  = $registry->getProviderRequestAuthentication( $providers[ $provider ] );
					$config['credential_configured'] = $authentication instanceof ApiKeyRequestAuthentication && '' !== $authentication->getApiKey() && strlen( $authentication->getApiKey() ) <= 512 && ! preg_match( '/[\x00-\x20\x7F]/', $authentication->getApiKey() );
				}
			}
		} catch ( Throwable $error ) {
			$config['credential_configured'] = false;
		}
		return $config;
	}

	/**
	 * Saves a genuinely optional provider through exact private-state CAS.
	 *
	 * @since 1.0.0
	 * @param int   $provider Approved provider.
	 * @param array $patch Complete nonsecret configuration without revision.
	 * @param int   $revision Exact displayed namespace revision.
	 * @return array|WP_Error Safe saved status.
	 */
	private static function vwv_save( $provider, array $patch, $revision ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! is_int( $revision ) || $revision < 1 || $revision >= PHP_INT_MAX || array_key_exists( 'revision', $patch ) || array_key_exists( 'credential_configured', $patch ) ) {
			return self::vwv_error( 'permission' );
		}
		$patch['revision'] = $revision + 1;
		$patch             = self::vwv_validate_configuration( $provider, $patch );
		if ( is_wp_error( $patch ) ) {
			return $patch;
		}
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $provider, $patch, $revision ) {
				$value = self::vwv_state( $state );
				if ( is_wp_error( $value ) || $value['revision'] !== $revision || $value['lease'] ) {
					return self::vwv_error( 'changed' );
				}
				$value['providers'][ $provider ] = $patch;
				++$value['revision'];
				$state['ai_ui'] = $value;
				return $state;
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$status = VWV_AI::vwv_status();
		return array(
			'saved'    => true,
			'revision' => $result['ai_ui']['revision'],
			'status'   => self::vwv_status_label( $status[ $provider ]['state'] ?? 'invalid' ),
		);
	}

	/**
	 * Binds reviews to native credential identity without disclosing the key.
	 *
	 * @since 1.0.0
	 * @param int $provider Approved numbered provider.
	 * @return string Private keyed authentication fingerprint, or empty when unavailable.
	 */
	private static function vwv_authentication( $provider ) {
		$providers = array(
			51 => 'openai',
			52 => 'anthropic',
			53 => 'google',
		);
		try {
			if ( ! isset( $providers[ $provider ] ) || ! class_exists( AiClient::class ) ) {
				return '';
			}
			$registry = AiClient::defaultRegistry();
			if ( ! $registry->hasProvider( $providers[ $provider ] ) ) {
				return '';
			}
			$authentication = $registry->getProviderRequestAuthentication( $providers[ $provider ] );
			if ( ! $authentication instanceof ApiKeyRequestAuthentication || '' === $authentication->getApiKey() || strlen( $authentication->getApiKey() ) > 512 || preg_match( '/[\x00-\x20\x7F]/', $authentication->getApiKey() ) ) {
				return '';
			}
			return hash_hmac( 'sha256', wp_json_encode( array( $provider, $registry->getProviderClassName( $providers[ $provider ] ), $authentication->getApiKey() ) ), wp_salt( 'auth' ) );
		} catch ( Throwable $error ) {
			return '';
		}
	}
	/**
	 * Hashes actual session identity without persisting its secret.
	 *
	 * @since 1.0.0
	 * @return string Current session digest.
	 */
	private static function vwv_session() {
		return hash_hmac( 'sha256', wp_get_session_token(), wp_salt( 'nonce' ) );
	}

	/**
	 * Reads the exact reviewed target through actual native APIs.
	 *
	 * @since 1.0.0
	 * @param string $operation Draft operation.
	 * @param int    $file Native file ID.
	 * @param int    $template Editable template ID.
	 * @return array|WP_Error Exact current target.
	 */
	private static function vwv_target( $operation, $file, $template ) {
		if ( 'template' === $operation ) {
			$target = VWV_Templates::vwv_get( $template );
			return is_wp_error( $target ) ? $target : array(
				'id'         => $template,
				'definition' => $target['definition'],
			);
		}
		$record = VWV_Store::vwv_record( $file );
		if ( is_wp_error( $record ) || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || get_current_user_id() !== $record['owner'] ) ) ) {
			return self::vwv_error( 'permission' );
		}
		$state  = VWV_Admission::vwv_read();
		$policy = is_wp_error( $state ) ? $state : VWV_Policy::vwv_snapshot( $state, $file );
		if ( is_wp_error( $policy ) ) {
			return $policy;
		}
		$terms = wp_get_object_terms( $file, 'vwv_tag', array( 'fields' => 'names' ) );
		if ( is_wp_error( $terms ) ) {
			return self::vwv_error( 'target' );
		}
		sort( $terms, SORT_STRING );
		return array(
			'id'          => $file,
			'owner'       => $record['owner'],
			'status'      => $record['status'],
			'current'     => $record['current'],
			'title'       => $record['title'],
			'description' => $record['description'],
			'fields'      => $record['fields'] ?? array(),
			'policy'      => $policy,
			'tags'        => $terms,
		);
	}

	/**
	 * Hashes a private exact review binding.
	 *
	 * @since 1.0.0
	 * @param array $value Exact JSON-compatible value.
	 * @return string SHA-256 digest.
	 */
	private static function vwv_hash( array $value ) {
		return hash( 'sha256', wp_json_encode( $value ) );
	}

	/**
	 * Generates an unapplied signed review without persisting raw drafts.
	 *
	 * @since 1.0.0
	 * @param array $input Strict customer input.
	 * @return array|WP_Error Exact review and signature.
	 */
	private static function vwv_draft( array $input ) {
		$provider  = $input['provider'] ?? null;
		$operation = $input['operation'] ?? null;
		$file      = $input['file'] ?? null;
		$template  = $input['template'] ?? 0;
		if ( ! is_int( $provider ) || ! is_string( $operation ) || ! in_array( $operation, array( 'template', 'content', 'summary', 'tags' ), true ) || ! is_int( $file ) || $file < 0 || ! is_int( $template ) || $template < 0 || ! is_string( $input['instruction'] ?? null ) || ( 'template' !== $operation && 0 === $file ) ) {
			return self::vwv_error( 'input' );
		}
		$config   = VWV_AI::vwv_configuration( $provider );
		$snapshot = $file ? VWV_AI::vwv_snapshot( $file, array(), true ) : array();
		$target   = self::vwv_target( $operation, $file, $template );
		if ( is_wp_error( $config ) || is_wp_error( $snapshot ) || is_wp_error( $target ) ) {
			return self::vwv_error( 'source' );
		}
		$authentication = self::vwv_authentication( $provider );
		$actor          = get_current_user_id();
		$session        = self::vwv_session();
		$draft          = VWV_AI::vwv_draft( $provider, $operation, $file, $input['instruction'], 'template' === $operation ? $target['definition'] : array() );
		if ( is_wp_error( $draft ) ) {
			return $draft;
		}
		$current = self::vwv_target( $operation, $file, $template );
		$now     = VWV_AI::vwv_configuration( $provider );
		$source  = $file ? VWV_AI::vwv_snapshot( $file, array(), true ) : array();
		if ( is_wp_error( $current ) || is_wp_error( $now ) || is_wp_error( $source ) || $current !== $target || get_current_user_id() !== $actor || self::vwv_session() !== $session || self::vwv_authentication( $provider ) !== $authentication || $now['generation'] !== $config['generation'] || ( $file && $source['identity'] !== $snapshot['identity'] ) ) {
			return self::vwv_error( 'changed' );
		}
		$review   = array(
			'schema'         => 1,
			'key'            => str_replace( '-', '', wp_generate_uuid4() ),
			'actor'          => get_current_user_id(),
			'session'        => self::vwv_session(),
			'expires'        => time() + 900,
			'provider'       => $provider,
			'generation'     => $config['generation'],
			'authentication' => $authentication,
			'operation'      => $operation,
			'file'           => $file,
			'template'       => $template,
			'identity'       => $snapshot['identity'] ?? '',
			'target'         => self::vwv_hash( $target ),
			'value'          => $draft['value'],
		);
		$envelope = wp_json_encode( $review );
		return array(
			'envelope'        => $envelope,
			'signature'       => hash_hmac( 'sha256', $envelope, wp_salt( 'auth' ) ),
			'value'           => $draft['value'],
			'review_required' => true,
			'applied'         => false,
		);
	}

	/**
	 * Authenticates an exact unexpired review for the current actor and session.
	 *
	 * @since 1.0.0
	 * @param array $input Exact signed review.
	 * @return array|WP_Error Verified private review.
	 */
	private static function vwv_review( array $input ) {
		$envelope  = $input['envelope'] ?? null;
		$signature = $input['signature'] ?? null;
		if ( ! is_string( $envelope ) || strlen( $envelope ) > 131072 || ! is_string( $signature ) || ! preg_match( '/^[a-f0-9]{64}$/D', $signature ) || ! hash_equals( hash_hmac( 'sha256', $envelope, wp_salt( 'auth' ) ), $signature ) ) {
			return self::vwv_error( 'review' );
		}
		$review = json_decode( $envelope, true, 12 );
		if ( ! is_array( $review ) || 1 !== ( $review['schema'] ?? null ) || ( $review['actor'] ?? null ) !== get_current_user_id() || ( $review['session'] ?? null ) !== self::vwv_session() || ! is_int( $review['expires'] ?? null ) || $review['expires'] < time() || $review['expires'] > time() + 900 || ! is_int( $review['file'] ?? null ) || ! is_int( $review['template'] ?? null ) || ! in_array( $review['operation'] ?? null, array( 'template', 'content', 'summary', 'tags' ), true ) || ! is_int( $review['provider'] ?? null ) || ! is_string( $review['target'] ?? null ) || ! is_string( $review['identity'] ?? null ) || ! is_string( $review['generation'] ?? null ) || ! is_string( $review['authentication'] ?? null ) || ! preg_match( '/^[a-f0-9]{64}$/D', $review['authentication'] ) || ! array_key_exists( 'value', $review ) ) {
			return self::vwv_error( 'review' );
		}
		return $review;
	}

	/**
	 * Validates source, configuration and target immediately before an effect.
	 *
	 * @since 1.0.0
	 * @param array $review Verified review.
	 * @return array|WP_Error Exact unchanged current target.
	 */
	private static function vwv_current( array $review ) {
		$config   = VWV_AI::vwv_configuration( $review['provider'] );
		$snapshot = $review['file'] ? VWV_AI::vwv_snapshot( $review['file'], array(), true ) : array();
		$target   = self::vwv_target( $review['operation'], $review['file'], $review['template'] );
		if ( $review['expires'] < time() || get_current_user_id() !== $review['actor'] || self::vwv_session() !== $review['session'] || is_wp_error( $config ) || ! $config['drafts'] || is_wp_error( $snapshot ) || is_wp_error( $target ) || $config['generation'] !== $review['generation'] || self::vwv_authentication( $review['provider'] ) !== $review['authentication'] || ( $review['file'] && $snapshot['identity'] !== $review['identity'] ) || self::vwv_hash( $target ) !== $review['target'] ) {
			return self::vwv_error( 'changed' );
		}
		return $target;
	}

	/**
	 * Derives only the explicitly reviewed target change.
	 *
	 * @since 1.0.0
	 * @param array $review Verified review.
	 * @param array $target Actual current target.
	 * @return array|WP_Error Expected exact outcome.
	 */
	private static function vwv_expected( array $review, array $target ) {
		$value = $review['value'];
		if ( 'template' === $review['operation'] ) {
			if ( ! is_array( $value ) || is_wp_error( VWV_Templates::vwv_validate( $value ) ) ) {
				return self::vwv_error( 'candidate' );
			}
			$target['definition']['content'] = $value['content'];
			++$target['definition']['revision'];
		} elseif ( 'tags' === $review['operation'] ) {
			if ( ! is_array( $value ) || ! array_is_list( $value ) || ! $value || count( $value ) > 20 ) {
				return self::vwv_error( 'candidate' );
			}
			foreach ( $value as $tag ) {
				if ( ! VWV_AI::vwv_text( $tag, 80 ) || sanitize_text_field( $tag ) !== $tag ) {
					return self::vwv_error( 'candidate' );
				}
			}
			$target['tags'] = array_values( array_unique( $value ) );
			sort( $target['tags'], SORT_STRING );
		} elseif ( ! VWV_AI::vwv_text( $value, 32768 ) || sanitize_textarea_field( $value ) !== $value ) {
			return self::vwv_error( 'candidate' );
		} elseif ( 'content' === $review['operation'] ) {
			$target['description'] = $value;
		} else {
			if ( strlen( $value ) > 4096 ) {
				return self::vwv_error( 'candidate' );
			}
			$target['fields']['summary'] = array(
				'type'  => 'text',
				'label' => __( 'Summary', 'vaultweave' ),
				'value' => $value,
			);
			if ( is_wp_error( VWV_Documents::vwv_validate_fields( $target['fields'] ) ) ) {
				return self::vwv_error( 'candidate' );
			}
		}
		return $target;
	}

	/**
	 * Applies an exact review once, retaining uncertain effects without replay.
	 *
	 * This does not exclude concurrent core/external editors or create a transaction.
	 *
	 * @since 1.0.0
	 * @param array $input Signed reviewed candidate.
	 * @return array|WP_Error Verified outcome or retained recovery failure.
	 */
	private static function vwv_apply( array $input ) {
		$review = self::vwv_review( $input );
		if ( is_wp_error( $review ) ) {
			return $review;
		}
		$target   = self::vwv_current( $review );
		$expected = is_wp_error( $target ) ? $target : self::vwv_expected( $review, $target );
		if ( is_wp_error( $expected ) ) {
			return $expected;
		}
		$key     = hash( 'sha256', $input['envelope'] );
		$claim   = str_replace( '-', '', wp_generate_uuid4() );
		$actor   = get_current_user_id();
		$session = self::vwv_session();
		$result  = VWV_Admission::vwv_change(
			static function ( $state ) use ( $key, $claim, $actor, $session, $review, $expected ) {
				$value = self::vwv_state( $state );
				if ( is_wp_error( $value ) || $value['lease'] || isset( $value['receipts'][ $key ] ) || count( $value['receipts'] ) >= 128 ) {
					return self::vwv_error( 'busy_or_replayed' );
				}
				$value['receipts'][ $key ] = array(
					'claim'   => $claim,
					'status'  => 'working',
					'actor'   => $actor,
					'session' => $session,
					'target'  => $review['target'],
					'result'  => self::vwv_hash( $expected ),
					'expires' => $review['expires'],
				);
				$value['lease']            = array(
					'key'   => $key,
					'claim' => $claim,
				);
				++$value['revision'];
				$state['ai_ui'] = $value;
				return $state;
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$current = self::vwv_current( $review );
		$owned   = self::vwv_state();
		if ( is_wp_error( $current ) || $current !== $target || is_wp_error( $owned ) || ( $owned['lease']['key'] ?? null ) !== $key || ( $owned['lease']['claim'] ?? null ) !== $claim ) {
			return self::vwv_error( 'review_required' );
		}
		try {
			if ( 'template' === $review['operation'] ) {
				$written = VWV_Templates::vwv_update( $review['template'], array( 'content' => $review['value']['content'] ), $target['definition']['revision'] );
			} elseif ( 'summary' === $review['operation'] ) {
				$written = VWV_Documents::vwv_save_fields( $review['file'], array( 'summary' => $expected['fields']['summary'] ), $actor );
			} elseif ( 'content' === $review['operation'] ) {
				$written = wp_update_post(
					wp_slash(
						array(
							'ID'           => $review['file'],
							'post_content' => $review['value'],
						)
					),
					true
				);
			} else {
				$written = wp_set_object_terms( $review['file'], $review['value'], 'vwv_tag', false );
			}
		} catch ( Throwable $error ) {
			return self::vwv_error( 'review_required' );
		}
		$after  = self::vwv_target( $review['operation'], $review['file'], $review['template'] );
		$config = VWV_AI::vwv_configuration( $review['provider'] );
		$source = $review['file'] ? VWV_AI::vwv_snapshot( $review['file'], array(), true ) : array();
		if ( is_wp_error( $written ) || ! $written || is_wp_error( $after ) || $after !== $expected || is_wp_error( $config ) || $config['generation'] !== $review['generation'] || self::vwv_authentication( $review['provider'] ) !== $review['authentication'] || is_wp_error( $source ) || ( $review['file'] && $source['identity'] !== $review['identity'] ) || get_current_user_id() !== $actor || self::vwv_session() !== $session ) {
			return self::vwv_error( 'review_required' );
		}
		$done = self::vwv_finish( $key, $claim, self::vwv_hash( $after ), 'done' );
		return is_wp_error( $done ) ? $done : array(
			'applied'   => true,
			'operation' => $review['operation'],
		);
	}

	/**
	 * Releases only the exact effect claim after actual or reviewed proof.
	 *
	 * @since 1.0.0
	 * @param string   $key Exact receipt key.
	 * @param string   $claim Exact retained worker claim.
	 * @param string   $result Actual target hash, or empty for uncertainty.
	 * @param string   $status Done or review_required.
	 * @param int|null $revision Optional exact reviewed namespace revision.
	 * @return array|WP_Error Accepted private state.
	 */
	private static function vwv_finish( $key, $claim, $result, $status, $revision = null ) {
		return VWV_Admission::vwv_change(
			static function ( $state ) use ( $key, $claim, $result, $status, $revision ) {
				$value = self::vwv_state( $state );
				if ( is_wp_error( $value ) || ( null !== $revision && $value['revision'] !== $revision ) || array(
					'key'   => $key,
					'claim' => $claim,
				) !== $value['lease'] ) {
					return self::vwv_error( 'claim' );
				}
				$value['receipts'][ $key ]['status'] = $status;
				$value['receipts'][ $key ]['result'] = $result;
				$value['lease']                      = array();
				++$value['revision'];
				$state['ai_ui'] = $value;
				return $state;
			}
		);
	}

	/**
	 * Reconciles a signed uncertain review after independent worker-stop proof.
	 *
	 * The actual target is compared to its pre-effect expected hash. No write,
	 * automatic replay, transaction or rollback of another editor is performed.
	 *
	 * @since 1.0.0
	 * @param array  $input Exact signed review.
	 * @param string $nonce Current administrator action nonce.
	 * @return array|WP_Error Actual outcome or retained review failure.
	 */
	public static function vwv_reconcile( array $input, $nonce ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! is_string( $nonce ) || ! wp_verify_nonce( $nonce, 'vwv_ai_ui' ) || ! is_callable( self::$vwv_recovery ) ) {
			return self::vwv_error( 'permission' );
		}
		$review = self::vwv_review( $input );
		$state  = self::vwv_state();
		if ( is_wp_error( $review ) || is_wp_error( $state ) || ! $state['lease'] || hash( 'sha256', $input['envelope'] ) !== $state['lease']['key'] ) {
			return self::vwv_error( 'claim' );
		}
		$claim = $state['lease']['claim'];
		try {
			$stopped = true === call_user_func( self::$vwv_recovery, $claim );
		} catch ( Throwable $error ) {
			$stopped = false;
		}
		if ( ! $stopped ) {
			return self::vwv_error( 'worker_not_verified' );
		}
		$target = self::vwv_target( $review['operation'], $review['file'], $review['template'] );
		$config = VWV_AI::vwv_configuration( $review['provider'] );
		$source = $review['file'] ? VWV_AI::vwv_snapshot( $review['file'], array(), true ) : array();
		if ( get_current_user_id() !== $review['actor'] || self::vwv_session() !== $review['session'] || is_wp_error( $target ) || is_wp_error( $config ) || is_wp_error( $source ) || $config['generation'] !== $review['generation'] || self::vwv_authentication( $review['provider'] ) !== $review['authentication'] || ( $review['file'] && $source['identity'] !== $review['identity'] ) ) {
			return self::vwv_error( 'review_required' );
		}
		$hash   = self::vwv_hash( $target );
		$status = $hash === $state['receipts'][ $state['lease']['key'] ]['result'] ? 'done' : 'review_required';
		$result = self::vwv_finish( $state['lease']['key'], $claim, $hash, $status, $state['revision'] );
		return is_wp_error( $result ) ? $result : array(
			'state'    => $status,
			'applied'  => 'done' === $status,
			'replayed' => false,
		);
	}
	/**
	 * Explicitly prunes completed receipts only after signed review expiry.
	 *
	 * @since 1.0.0
	 * @param int    $revision Exact current private namespace revision.
	 * @param string $nonce Current manager action nonce.
	 * @return array|WP_Error Safe retained count and updated revision.
	 */
	public static function vwv_prune( $revision, $nonce ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! is_string( $nonce ) || ! wp_verify_nonce( $nonce, 'vwv_ai_ui' ) || ! is_int( $revision ) ) {
			return self::vwv_error( 'permission' );
		}
		$now    = time();
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $revision, $now ) {
				$value = self::vwv_state( $state );
				if ( is_wp_error( $value ) || $value['lease'] || $revision !== $value['revision'] ) {
					return self::vwv_error( 'revision' );
				}
				foreach ( $value['receipts'] as $key => $receipt ) {
					if ( 'done' === $receipt['status'] && $receipt['expires'] < $now ) {
						unset( $value['receipts'][ $key ] );
					}
				}
				++$value['revision'];
				$state['ai_ui'] = $value;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : array(
			'pruned'   => true,
			'revision' => $result['ai_ui']['revision'],
			'retained' => count( $result['ai_ui']['receipts'] ),
		);
	}

	/**
	 * Returns the current effect claim without personal draft content.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Safe claim status.
	 */
	public static function vwv_effect_status() {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error( 'permission' );
		}
		$value = self::vwv_state();
		return is_wp_error( $value ) ? $value : array(
			'revision' => $value['revision'],
			'claim'    => $value['lease']['claim'] ?? '',
			'state'    => $value['lease'] ? 'review_required' : 'available',
			'retained' => count( $value['receipts'] ),
		);
	}
	/**
	 * Recovers only after independent stopped-worker proof, never repeating writes.
	 *
	 * @since 1.0.0
	 * @param string $claim Exact retained claim.
	 * @param int    $revision Currently reviewed namespace revision.
	 * @param string $nonce Current action nonce.
	 * @return array|WP_Error Reviewed uncertainty; no replay or automatic rollback.
	 */
	public static function vwv_recover( $claim, $revision, $nonce ) {
		if ( ! current_user_can( 'manage_vwv' ) || ! is_string( $nonce ) || ! wp_verify_nonce( $nonce, 'vwv_ai_ui' ) || ! is_callable( self::$vwv_recovery ) ) {
			return self::vwv_error( 'permission' );
		}
		$state = self::vwv_state();
		if ( is_wp_error( $state ) || $state['revision'] !== $revision || ! $state['lease'] || $state['lease']['claim'] !== $claim ) {
			return self::vwv_error( 'claim' );
		}
		try {
			$stopped = true === call_user_func( self::$vwv_recovery, $claim );
		} catch ( Throwable $error ) {
			$stopped = false;
		}
		if ( ! $stopped ) {
			return self::vwv_error( 'worker_not_verified' );
		}
		$result = self::vwv_finish( $state['lease']['key'], $claim, '', 'review_required', $revision );
		return is_wp_error( $result ) ? $result : array(
			'state'    => 'review_required',
			'replayed' => false,
			'revision' => $result['ai_ui']['revision'],
		);
	}

	/**
	 * Validates explicit scope; IDs never confer permission.
	 *
	 * @since 1.0.0
	 * @param mixed $ids Customer selected scope.
	 * @return array|WP_Error Strict distinct scope.
	 */
	private static function vwv_ids( $ids ) {
		if ( ! is_array( $ids ) || ! array_is_list( $ids ) || ! $ids || count( $ids ) > 50 ) {
			return self::vwv_error( 'scope' );
		}
		foreach ( $ids as $id ) {
			if ( ! is_int( $id ) || $id < 1 ) {
				return self::vwv_error( 'scope' );
			}
		}
		return array_values( array_unique( $ids ) );
	}

	/**
	 * Dispatches authenticated current-user actions to actual native domain APIs.
	 *
	 * @since 1.0.0
	 * @param string $operation Recognized action.
	 * @param array  $input Strict input, never credentials or Policy proof.
	 * @param string $nonce Current-session action nonce.
	 * @return mixed Actual safe domain result or WP_Error.
	 */
	public static function vwv_dispatch( $operation, array $input, $nonce ) {
		if ( ! get_current_user_id() || ! is_string( $nonce ) || ! wp_verify_nonce( $nonce, 'vwv_ai_ui' ) || ! is_string( $operation ) || strlen( wp_json_encode( $input ) ) > 196608 || array_key_exists( 'context', $input ) || array_key_exists( 'contexts', $input ) || array_key_exists( 'actor', $input ) ) {
			return self::vwv_error( 'permission' );
		}
		if ( 'save' === $operation ) {
			return isset( $input['provider'], $input['configuration'], $input['revision'] ) && is_int( $input['provider'] ) && is_array( $input['configuration'] ) ? self::vwv_save( $input['provider'], $input['configuration'], $input['revision'] ) : self::vwv_error( 'input' );
		}
		if ( 'prune' === $operation ) {
			return self::vwv_prune( $input['revision'] ?? null, $nonce );
		}
		if ( 'draft' === $operation ) {
			return self::vwv_draft( $input );
		}
		if ( 'apply' === $operation ) {
			return true === ( $input['reviewed'] ?? null ) ? self::vwv_apply( $input ) : self::vwv_error( 'review' );
		}
		if ( 'status' === $operation || 'rebuild' === $operation ) {
			$file = $input['file'] ?? null;
			return ! is_int( $file ) || 1 > $file ? self::vwv_error( 'input' ) : ( 'status' === $operation ? VWV_Semantic::vwv_status( $file ) : VWV_Semantic::vwv_rebuild( $file, 4 ) );
		}
		if ( 'collections' === $operation ) {
			return VWV_Semantic::vwv_collections();
		}
		if ( in_array( $operation, array( 'collection_run', 'collection_delete' ), true ) ) {
			if ( ! is_string( $input['key'] ?? null ) ) {
				return self::vwv_error( 'input' );
			}
			return 'collection_run' === $operation ? self::vwv_results( VWV_Semantic::vwv_collection_run( $input['key'] ) ) : VWV_Semantic::vwv_collection_delete( $input['key'] );
		}
		$ids = self::vwv_ids( $input['ids'] ?? null );
		if ( is_wp_error( $ids ) || ! VWV_AI::vwv_text( $input['question'] ?? null ) ) {
			return self::vwv_error( 'input' );
		}
		if ( 'query' === $operation ) {
			return self::vwv_results( VWV_Semantic::vwv_query( $input['question'], $ids ) );
		}
		if ( 'answer' === $operation ) {
			return is_int( $input['provider'] ?? null ) ? self::vwv_results( VWV_Semantic::vwv_answer( $input['provider'], $input['question'], $ids ) ) : self::vwv_error( 'input' );
		}
		if ( 'collection_save' === $operation && is_string( $input['key'] ?? null ) && is_string( $input['name'] ?? null ) && ( is_int( $input['threshold'] ?? null ) || is_float( $input['threshold'] ?? null ) ) ) {
			return VWV_Semantic::vwv_collection_save( $input['key'], $input['name'], $input['question'], $ids, $input['threshold'] );
		}
		return self::vwv_error( 'operation' );
	}

	/**
	 * Adds native immutable source links only after another current byte check.
	 *
	 * @since 1.0.0
	 * @param array|WP_Error $result Actual native query or answer.
	 * @return array|WP_Error Rechecked safe results with controlled source links.
	 */
	private static function vwv_results( $result ) {
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$answer = array_key_exists( 'citations', $result );
		$rows   = $answer ? $result['citations'] : $result;
		foreach ( $rows as $key => $row ) {
			$snapshot = VWV_AI::vwv_snapshot( $row['file'] );
			if ( is_wp_error( $snapshot ) || $snapshot['version'] !== $row['version'] ) {
				return self::vwv_error( 'changed' );
			}
			$url                 = VWV_Delivery::vwv_url(
				$row['file'],
				array(
					'version' => $snapshot['version'],
					'member'  => $snapshot['member_id'],
					'inline'  => 1,
				)
			);
			$rows[ $key ]['url'] = $url . ( $row['page'] > 0 ? '#page=' . $row['page'] : '' );
		}
		if ( $answer ) {
			$result['citations'] = $rows;
			return $result;
		}
		return $rows;
	}
	/**
	 * Handles only the registered authenticated native AJAX route.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_ajax() {
		check_ajax_referer( 'vwv_ai_ui', 'vwv_nonce' );
		$raw       = filter_input( INPUT_POST, 'vwv_payload', FILTER_UNSAFE_RAW );
		$operation = filter_input( INPUT_POST, 'vwv_operation', FILTER_UNSAFE_RAW );
		$nonce     = filter_input( INPUT_POST, 'vwv_nonce', FILTER_UNSAFE_RAW );
		if ( ! is_string( $raw ) || strlen( $raw ) > 196608 || ! is_string( $operation ) || ! is_string( $nonce ) ) {
			wp_send_json_error( array( 'message' => self::vwv_error( 'input' )->get_error_message() ), 400 );
		}
		$input  = json_decode( $raw, true, 14 );
		$result = is_array( $input ) ? self::vwv_dispatch( $operation, $input, $nonce ) : self::vwv_error( 'input' );
		if ( is_wp_error( $result ) ) {
			wp_send_json_error(
				array(
					'message' => $result->get_error_message(),
					'code'    => $result->get_error_code(),
				),
				400
			);
		}
		wp_send_json_success( $result );
	}

	/**
	 * Loads assets only for an actual rendered owned component.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_assets() {
		wp_enqueue_style( 'vwv-ai', VWV_URL . 'assets/css/ai.css', array(), VWV_VERSION );
		wp_enqueue_script( 'vwv-ai', VWV_URL . 'assets/js/ai.js', array(), VWV_VERSION, true );
		wp_localize_script(
			'vwv-ai',
			'vwvAIUI',
			array(
				'url'      => admin_url( 'admin-ajax.php' ),
				'nonce'    => wp_create_nonce( 'vwv_ai_ui' ),
				'working'  => __( 'Working…', 'vaultweave' ),
				'failed'   => __( 'The request could not be completed. Check its actual result before retrying.', 'vaultweave' ),
				'saved'    => __( 'Settings saved. The current revision is ready.', 'vaultweave' ),
				'pruned'   => __( 'Expired completed receipts removed. Active and uncertain claims remain retained.', 'vaultweave' ),
				'applied'  => __( 'The reviewed suggestion was applied.', 'vaultweave' ),
				'review'   => __( 'Review this exact suggestion. It has not been applied.', 'vaultweave' ),
				'apply'    => __( 'Apply reviewed suggestion', 'vaultweave' ),
				'confirm'  => __( 'I reviewed this exact suggestion and its target.', 'vaultweave' ),
				'empty'    => __( 'No authorized supporting results are available.', 'vaultweave' ),
				'run'      => __( 'Run collection', 'vaultweave' ),
				'delete'   => __( 'Delete saved collection', 'vaultweave' ),
				'source'   => __( 'Open protected source', 'vaultweave' ),
				'complete' => __( 'Action completed.', 'vaultweave' ),
			)
		);
	}

	/**
	 * Renders a native connected field with a unique ID.
	 *
	 * @since 1.0.0
	 * @param string $name Recognized input name.
	 * @param string $label Customer label.
	 * @param string $value Current value.
	 * @param string $type Native input type.
	 * @return void
	 */
	private static function vwv_field( $name, $label, $value = '', $type = 'text' ) {
		$id = wp_unique_id( 'vwv-ai-' );
		echo '<label class="vwv-ai-field" for="' . esc_attr( $id ) . '"><span>' . esc_html( $label ) . '</span><input id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" type="' . esc_attr( $type ) . '" value="' . esc_attr( $value ) . '"' . ( 'number' === $type ? ' step="any"' : '' ) . ' /></label>';
	}

	/**
	 * Renders a real native switch with an explicit purpose.
	 *
	 * @since 1.0.0
	 * @param string $name Recognized switch.
	 * @param string $label Customer purpose.
	 * @param bool   $enabled Current state.
	 * @return void
	 */
	private static function vwv_switch( $name, $label, $enabled ) {
		$id = wp_unique_id( 'vwv-ai-' );
		echo '<label class="vwv-ai-switch" for="' . esc_attr( $id ) . '"><input id="' . esc_attr( $id ) . '" type="checkbox" name="' . esc_attr( $name ) . '" value="1" ' . checked( $enabled, true, false ) . ' /><span>' . esc_html( $label ) . '</span></label>';
	}

	/**
	 * Renders genuine manager setup without duplicating connector credentials.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_integrations() {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return;
		}
		self::vwv_assets();
		$state = self::vwv_state();
		if ( is_wp_error( $state ) ) {
			echo '<p class="vwv-ai-error">' . esc_html( $state->get_error_message() ) . '</p>';
			return;
		}
		if ( $state['lease'] ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'An interrupted suggestion needs administrator review of its actual target and stopped worker before another apply operation. Recovery does not repeat the suggestion or undo another edit.', 'vaultweave' ) . '</p></div>';
		}
		$status = VWV_AI::vwv_status();
		echo '<section id="vwv-ai-setup" class="vwv-ai-ui"><h3>' . esc_html__( 'AI assistance and private discovery', 'vaultweave' ) . '</h3><p>' . esc_html__( 'All AI features are optional. Enabled actions send authorized excerpts, instructions or questions to the selected provider. Masking is best effort; it cannot guarantee removal of confidential information or provider non-retention. Vectors remain local.', 'vaultweave' ) . '</p><p><a href="' . esc_url( admin_url( 'options-connectors.php' ) ) . '">' . esc_html__( 'Manage credentials in WordPress Connectors', 'vaultweave' ) . '</a></p>';
		foreach ( self::VWV_PROVIDERS as $provider => $name ) {
			$config = $state['providers'][ $provider ] ?? VWV_AI::vwv_defaults();
			echo '<form method="post" class="vwv-ai-form vwv-ai-card" data-vwv-ai-action="save" data-vwv-ai-provider="' . esc_attr( $provider ) . '" data-vwv-ai-revision="' . esc_attr( $state['revision'] ) . '"><h4>' . esc_html( $name ) . '</h4><p class="vwv-ai-setup-state">' . esc_html( self::vwv_status_label( $status[ $provider ]['state'] ?? 'invalid' ) ) . '</p>';
			self::vwv_switch( 'drafts', __( 'Enable reviewed drafts', 'vaultweave' ), $config['drafts'] );
			if ( 51 === $provider ) {
				self::vwv_switch( 'embeddings', __( 'Enable private semantic discovery', 'vaultweave' ), $config['embeddings'] );
				self::vwv_field( 'embedding_model', __( 'Embedding model', 'vaultweave' ), $config['embedding_model'] );
				self::vwv_field( 'dimension', __( 'Embedding dimensions', 'vaultweave' ), (string) $config['dimension'], 'number' );
			}
			if ( 53 !== $provider ) {
				self::vwv_switch( 'answers', __( 'Enable cited answers', 'vaultweave' ), $config['answers'] );
			}
			self::vwv_field( 'model', __( 'Text model', 'vaultweave' ), $config['model'] );
			self::vwv_switch( 'mask', __( 'Mask recognizable personal information before sending', 'vaultweave' ), $config['mask'] );
			if ( 53 === $provider ) {
				self::vwv_switch( 'confidential', __( 'Allow authorized private document text to Gemini', 'vaultweave' ), $config['confidential'] );
			}
			self::vwv_field( 'max_tokens', __( 'Maximum response tokens', 'vaultweave' ), (string) $config['max_tokens'], 'number' );
			self::vwv_field( 'workspace', __( 'Provider workspace ID (optional)', 'vaultweave' ), $config['workspace'] );
			echo '<button type="submit" class="button button-primary">' . esc_html__( 'Save AI settings', 'vaultweave' ) . '</button><output class="vwv-ai-feedback" aria-live="polite"></output></form>';
		}
		echo '<form method="post" class="vwv-ai-form vwv-ai-card" data-vwv-ai-action="prune" data-vwv-ai-revision="' . esc_attr( $state['revision'] ) . '"><h4>' . esc_html__( 'Completed suggestion receipts', 'vaultweave' ) . '</h4><p>' . esc_html__( 'Remove only completed receipts after their exact signed review has expired. Active and uncertain claims are retained; expired suggestions remain invalid.', 'vaultweave' ) . '</p><button type="submit" class="button">' . esc_html__( 'Remove expired completed receipts', 'vaultweave' ) . '</button><output class="vwv-ai-feedback" aria-live="polite"></output></form>';
		echo '</section>';
		self::vwv_draft_form( 0 );
		self::vwv_semantic_controls( array() );
	}

	/**
	 * Converts setup state into truthful ordinary customer language.
	 *
	 * @since 1.0.0
	 * @param string $state Safe setup state.
	 * @return string Localized label.
	 */
	private static function vwv_status_label( $state ) {
		$labels = array(
			'disabled'              => __( 'Off. No AI service requests are made.', 'vaultweave' ),
			'configured_unverified' => __( 'Configured; the live provider has not been verified.', 'vaultweave' ),
			'missing_credentials'   => __( 'Setup required: add the provider credential in WordPress Connectors.', 'vaultweave' ),
			'missing_provider'      => __( 'Setup required: install the matching official WordPress AI provider plugin.', 'vaultweave' ),
			'missing_framework'     => __( 'Setup required: enable the native WordPress AI Client.', 'vaultweave' ),
			'invalid'               => __( 'Setup required: review the selected model and operation settings.', 'vaultweave' ),
		);
		return $labels[ $state ] ?? $labels['invalid'];
	}

	/**
	 * Identifies enabled features that still need provider setup.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_notices() {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return;
		}
		$status = VWV_AI::vwv_status();
		if ( is_wp_error( $status ) ) {
			return;
		}

		$labels   = array(
			'drafts'     => __( 'Reviewed drafts', 'vaultweave' ),
			'embeddings' => __( 'Private semantic discovery', 'vaultweave' ),
			'answers'    => __( 'Cited answers', 'vaultweave' ),
		);
		$warnings = array();
		foreach ( self::VWV_PROVIDERS as $provider => $name ) {
			$row = $status[ $provider ];
			if ( empty( $row['warning'] ) && 'invalid' !== $row['state'] ) {
				continue;
			}
			$features   = array_intersect_key( $labels, array_filter( $row ) );
			$affected   = $features ? implode( _x( ', ', 'Separator between affected AI features in a dashboard warning.', 'vaultweave' ), $features ) : __( 'AI settings', 'vaultweave' );
			$warnings[] = sprintf(
				/* translators: 1: Provider name, 2: Affected features, 3: Setup status. */
				__( '%1$s (%2$s): %3$s', 'vaultweave' ),
				$name,
				$affected,
				self::vwv_status_label( $row['state'] )
			);
		}
		if ( ! $warnings ) {
			return;
		}

		echo '<div class="notice notice-warning is-dismissible"><p><strong>' . esc_html__( 'VaultWeave AI setup needs attention.', 'vaultweave' ) . '</strong></p><ul class="ul-disc">';
		foreach ( $warnings as $warning ) {
			echo '<li>' . esc_html( $warning ) . '</li>';
		}
		echo '</ul><p>' . esc_html__( 'Live provider verification awaits setup.', 'vaultweave' ) . ' <a href="' . esc_url( VWV_Admin::vwv_url( 'integrations' ) . '#vwv-ai-setup' ) . '">' . esc_html__( 'Review AI setup', 'vaultweave' ) . '</a></p></div>';
	}

	/**
	 * Renders source-bound suggestions and genuine bounded index actions.
	 *
	 * @since 1.0.0
	 * @param int $file Native managed file ID.
	 * @return void
	 */
	public static function vwv_file( $file ) {
		if ( ! is_int( $file ) || $file < 1 || is_wp_error( self::vwv_target( 'content', $file, 0 ) ) ) {
			return;
		}
		self::vwv_assets();
		self::vwv_draft_form( $file );
		echo '<section class="vwv-ai-ui"><h3>' . esc_html__( 'Semantic index', 'vaultweave' ) . '</h3><form method="post" class="vwv-ai-form" data-vwv-ai-action="rebuild" data-vwv-ai-file="' . esc_attr( $file ) . '"><p>' . esc_html__( 'Each step processes at most four chunks. Continue until the actual result says ready.', 'vaultweave' ) . '</p><button type="submit" class="button">' . esc_html__( 'Build next semantic index step', 'vaultweave' ) . '</button><output class="vwv-ai-feedback" aria-live="polite"></output></form><form method="post" class="vwv-ai-form" data-vwv-ai-action="status" data-vwv-ai-file="' . esc_attr( $file ) . '"><button type="submit" class="button">' . esc_html__( 'Check semantic index', 'vaultweave' ) . '</button><output class="vwv-ai-feedback" aria-live="polite"></output></form></section>';
	}

	/**
	 * Renders bounded native selectors after current domain authorization.
	 *
	 * @since 1.0.0
	 * @param string $name Source file, semantic scope or template.
	 * @param array  $ids Explicit main component scope, or empty for current candidates.
	 * @return void
	 */
	private static function vwv_selector( $name, array $ids = array() ) {
		$template = 'template' === $name;
		$multiple = 'ids' === $name;
		$explicit = (bool) $ids;
		if ( ! $ids ) {
			$query = new WP_Query(
				array(
					'post_type'      => $template ? 'vwv_template' : 'vwv_file',
					'post_status'    => 'private',
					'fields'         => 'ids',
					'posts_per_page' => 50,
					'no_found_rows'  => true,
					'orderby'        => 'ID',
					'order'          => 'DESC',
				)
			);
			$ids   = array_map( 'intval', $query->posts );
		}
		$label = $template ? __( 'Editable template', 'vaultweave' ) : ( $multiple ? __( 'Documents to search', 'vaultweave' ) : __( 'Source document', 'vaultweave' ) );
		$id    = wp_unique_id( 'vwv-ai-select-' );
		echo '<label class="vwv-ai-field" for="' . esc_attr( $id ) . '"><span>' . esc_html( $label ) . '</span><select id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '"' . ( $multiple ? ' multiple="multiple" size="5"' : '' ) . '>';
		if ( ! $multiple ) {
			echo '<option value="0">' . esc_html( $template ? __( 'Choose an editable template', 'vaultweave' ) : __( 'No source text (template only)', 'vaultweave' ) ) . '</option>';
		}
		foreach ( array_slice( $ids, 0, 50 ) as $file ) {
			$record = $template ? VWV_Templates::vwv_get( $file ) : VWV_AI::vwv_snapshot( $file, array(), ! $multiple );
			if ( is_wp_error( $record ) ) {
				continue;
			}
			echo '<option value="' . esc_attr( $file ) . '"' . ( $multiple && $explicit ? ' selected="selected"' : '' ) . '>' . esc_html( $record['title'] ) . '</option>';
		}
		echo '</select></label><p>' . esc_html__( 'Choose from up to 50 current native candidates. Documents include only supported indexed sources you can currently access. Open a scoped library for its selected document set.', 'vaultweave' ) . '</p>';
	}
	/**
	 * Renders review-only draft controls, never an automatically applied value.
	 *
	 * @since 1.0.0
	 * @param int $file Current source, or zero for explicit manager selection.
	 * @return void
	 */
	private static function vwv_draft_form( $file ) {
		echo '<section class="vwv-ai-ui"><h3>' . esc_html__( 'Reviewed suggestions', 'vaultweave' ) . '</h3><form method="post" class="vwv-ai-form" data-vwv-ai-action="draft" data-vwv-ai-file="' . esc_attr( $file ) . '">';
		if ( ! $file ) {
			self::vwv_selector( 'file' );
		}
		self::vwv_selector( 'template' );
		echo '<label class="vwv-ai-field"><span>' . esc_html__( 'Provider', 'vaultweave' ) . '</span><select name="provider"><option value="51">OpenAI</option><option value="52">Anthropic</option><option value="53">Gemini</option></select></label><label class="vwv-ai-field"><span>' . esc_html__( 'Suggestion', 'vaultweave' ) . '</span><select name="operation"><option value="summary">' . esc_html__( 'Document summary field', 'vaultweave' ) . '</option><option value="tags">' . esc_html__( 'Replace document tags', 'vaultweave' ) . '</option><option value="content">' . esc_html__( 'Replace file description', 'vaultweave' ) . '</option><option value="template">' . esc_html__( 'Editable template content', 'vaultweave' ) . '</option></select></label>';
		self::vwv_field( 'instruction', __( 'What should the suggestion do?', 'vaultweave' ) );
		echo '<p>' . esc_html__( 'Supported: OpenAI for all suggestions; Anthropic for summary and tags; Gemini for template and description. Applying replaces only the named target after you review the exact suggestion.', 'vaultweave' ) . '</p><button type="submit" class="button">' . esc_html__( 'Generate suggestion to review', 'vaultweave' ) . '</button><output class="vwv-ai-feedback" aria-live="polite"></output><div class="vwv-ai-review"></div></form></section>';
	}

	/**
	 * Renders an authorized semantic component callable by main portal composition.
	 *
	 * @since 1.0.0
	 * @param array $ids Explicit file scope; every later action rechecks actual access.
	 * @return string Current-user controls without unauthorized metadata.
	 */
	public static function vwv_render( array $ids = array() ) {
		if ( ! get_current_user_id() ) {
			return '<p class="vwv-ai-ui">' . esc_html__( 'Sign in to search your authorized document scope.', 'vaultweave' ) . '</p>';
		}
		if ( $ids && is_wp_error( self::vwv_ids( $ids ) ) ) {
			return '';
		}
		self::vwv_assets();
		ob_start();
		self::vwv_semantic_controls( $ids );
		return ob_get_clean();
	}

	/**
	 * Prints escaped native controls inside an already authorized component.
	 *
	 * @since 1.0.0
	 * @param array $ids Explicit current-user file scope.
	 * @return void
	 */
	private static function vwv_semantic_controls( array $ids ) {
		echo '<section class="vwv-ai-ui"><h3>' . esc_html__( 'Private semantic library', 'vaultweave' ) . '</h3><p>' . esc_html__( 'Search and ask questions using currently authorized indexed files. Questions and authorized excerpts may be sent to your enabled provider. Saved collections rerun against current access and versions.', 'vaultweave' ) . '</p><form method="post" class="vwv-ai-form" data-vwv-ai-action="query">';
		self::vwv_selector( 'ids', $ids );
		self::vwv_field( 'question', __( 'Question or meaning to find', 'vaultweave' ) );
		echo '<label class="vwv-ai-field"><span>' . esc_html__( 'Answer provider', 'vaultweave' ) . '</span><select name="provider"><option value="51">OpenAI</option><option value="52">Anthropic</option></select></label>';
		self::vwv_field( 'name', __( 'Collection name (when saving)', 'vaultweave' ) );
		self::vwv_field( 'threshold', __( 'Minimum collection similarity (-1 to 1)', 'vaultweave' ), '0', 'number' );
		echo '<div class="vwv-ai-actions"><button type="submit" name="vwv_operation" value="query" class="button">' . esc_html__( 'Find related passages', 'vaultweave' ) . '</button><button type="submit" name="vwv_operation" value="answer" class="button">' . esc_html__( 'Ask with citations', 'vaultweave' ) . '</button><button type="submit" name="vwv_operation" value="collection_save" class="button">' . esc_html__( 'Save collection', 'vaultweave' ) . '</button><button type="submit" name="vwv_operation" value="collections" class="button">' . esc_html__( 'My saved collections', 'vaultweave' ) . '</button></div><output class="vwv-ai-feedback" aria-live="polite"></output><div class="vwv-ai-results"></div></form></section>';
	}

	/**
	 * Exposes the consistently named public semantic component shortcode.
	 *
	 * @since 1.0.0
	 * @param array $attributes Optional explicit file scope.
	 * @return string Current-user component.
	 */
	public static function vwv_shortcode( $attributes ) {
		$attributes = shortcode_atts( array( 'ids' => '' ), is_array( $attributes ) ? $attributes : array(), 'vaultweave_semantic_library' );
		$ids        = array();
		if ( ! is_string( $attributes['ids'] ) || strlen( $attributes['ids'] ) > 600 ) {
			return '';
		}
		if ( '' !== $attributes['ids'] ) {
			foreach ( explode( ',', $attributes['ids'] ) as $id ) {
				if ( ! preg_match( '/^[1-9][0-9]{0,9}$/D', trim( $id ) ) ) {
					return '';
				}
				$ids[] = (int) trim( $id );
			}
		}
		return self::vwv_render( $ids );
	}
}
