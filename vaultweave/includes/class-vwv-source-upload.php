<?php
/**
 * Native Media upload choices and attachment-bound protection progress.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/** Composes native uploads, current source authority and existing Jobs. */
final class VWV_Source_Upload {

	/**
	 * Request-local successful native upload intent.
	 *
	 * @var array
	 */
	private static $vwv_upload = array();
	/**
	 * Actual final generation candidates in this request.
	 *
	 * @var array
	 */
	private static $vwv_ready = array();
	/**
	 * Exact native resume request identity.
	 *
	 * @var array
	 */
	private static $vwv_resume = array();
	/**
	 * Exact post-permission REST finalizer frame, without AJAX retry fallback.
	 *
	 * @var array
	 */
	private static $vwv_finalize = array();
	/**
	 * Whether hooks are registered in this request.
	 *
	 * @var bool
	 */
	private static $vwv_registered = false;
	/**
	 * Whether a current request capture needs explicit review.
	 *
	 * @var bool
	 */
	private static $vwv_failed = false;

	/**
	 * Returns a safe error without a source path or session value.
	 *
	 * @param string $reason Stable failure code.
	 * @return WP_Error
	 */
	private static function vwv_error( $reason ) {
		return new WP_Error( 'vwv_source_upload_' . $reason, __( 'The upload protection needs current permission, source setup or a reviewed recovery. The original upload was preserved.', 'vaultweave' ) );
	}

	/**
	 * Registers native UI, intake, genuine resume and progress hooks once.
	 *
	 * @return void
	 */
	public static function vwv_register() {
		if ( self::$vwv_registered ) {
			return; }
		self::$vwv_registered = true;
		add_action( 'pre-upload-ui', array( __CLASS__, 'vwv_render' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'vwv_assets' ) );
		add_filter( 'wp_handle_upload_prefilter', array( __CLASS__, 'vwv_prefilter' ) );
		add_filter( 'wp_handle_upload', array( __CLASS__, 'vwv_uploaded' ), 20, 2 );
		add_action( 'add_attachment', array( __CLASS__, 'vwv_attached' ) );
		add_action( 'wp_ajax_media-create-image-subsizes', array( __CLASS__, 'vwv_resume' ), 0 );
		add_filter( 'rest_dispatch_request', array( __CLASS__, 'vwv_finalize_dispatch' ), PHP_INT_MAX, 4 );
		add_filter( 'rest_request_after_callbacks', array( __CLASS__, 'vwv_finalize_finished' ), PHP_INT_MAX, 3 );
		add_action( 'wp_ajax_vwv_source_upload_status', array( __CLASS__, 'vwv_handle_status' ) );
		add_action( 'admin_notices', array( __CLASS__, 'vwv_warning' ) );
	}

	/**
	 * Checks the actual current uploader, never a supplied actor.
	 *
	 * @param int $attachment Optional exact attachment.
	 * @return bool
	 */
	private static function vwv_permission( $attachment = 0 ) {
		$actor = get_current_user_id();
		$post  = $attachment ? get_post( $attachment ) : null;
		return $actor > 0 && '' !== wp_get_session_token() && current_user_can( 'upload_files' ) && ( current_user_can( 'manage_vwv' ) || ( current_user_can( 'upload_vwv' ) && current_user_can( 'manage_own_vwv' ) && ( ! $attachment || ( $post && (int) $post->post_author === $actor ) ) ) ) && ( ! $attachment || ( $post && 'attachment' === $post->post_type && current_user_can( 'edit_post', $attachment ) ) );
	}

	/**
	 * Resolves only current native Media revisions, never browser paths.
	 *
	 * @return array|WP_Error
	 */
	private static function vwv_configuration() {
		$choices = VWV_Source_UI::vwv_configuration();
		$roots   = VWV_Source_Host::vwv_roots( get_current_user_id() );
		if ( is_wp_error( $choices ) || is_wp_error( $roots ) || ! isset( $roots['media'] ) ) {
			return self::vwv_error( 'configuration' ); }
		return array(
			'revision'      => $roots['media']['revision'],
			'configuration' => $choices['revision'],
			'enabled'       => true === ( $choices['roots']['media']['enabled'] ?? false ) && ( $choices['roots']['media']['revision'] ?? '' ) === $roots['media']['revision'],
		);
	}

	/**
	 * Renders the actual per-upload native control without changing defaults.
	 *
	 * @return void
	 */
	public static function vwv_render() {
		if ( ! self::vwv_permission() ) {
			return; }
		$config = self::vwv_configuration();
		if ( is_wp_error( $config ) ) {
			return; }
		echo '<div class="vwv-source-upload"><label>' . esc_html__( 'Source protection for this upload', 'vaultweave' ) . '<select name="vwv_source_choice"><option value="default">' . esc_html__( 'Use automatic protection settings', 'vaultweave' ) . '</option><option value="protect">' . esc_html__( 'Protect this upload', 'vaultweave' ) . '</option><option value="ordinary">' . esc_html__( 'Use ordinary upload', 'vaultweave' ) . '</option></select></label>';
		foreach ( array(
			'nonce'         => wp_create_nonce( 'vwv_source_upload_choice' ),
			'revision'      => $config['revision'],
			'configuration' => (string) $config['configuration'],
		) as $key => $value ) {
			echo '<input type="hidden" name="vwv_source_' . esc_attr( $key ) . '" value="' . esc_attr( $value ) . '">';
		}
		echo '<p>' . esc_html__( 'Protection finishes after native file processing and verified private import. Ordinary upload does not remove existing protection or override server rules.', 'vaultweave' ) . '</p><p class="vwv-source-upload-progress" role="status" aria-live="polite"></p></div>';
	}

	/**
	 * Loads the native uploader adapter on genuine Media-capable admin screens.
	 *
	 * @param string $hook Actual admin hook.
	 * @return void
	 */
	public static function vwv_assets( $hook ) {
		if ( ! self::vwv_permission() || ! in_array( $hook, array( 'upload.php', 'media-new.php', 'post.php', 'post-new.php', 'media-upload-popup' ), true ) ) {
			return; }
		wp_enqueue_script( 'vwv-source-upload', VWV_URL . 'assets/js/source-upload.js', array( 'jquery', 'wp-plupload' ), VWV_VERSION, true );
		wp_localize_script(
			'vwv-source-upload',
			'vwvSourceUpload',
			array(
				'url'      => admin_url( 'admin-ajax.php' ),
				'nonce'    => wp_create_nonce( 'vwv_source_upload_status' ),
				'pending'  => __( 'Upload complete. Source protection is pending; review progress in VaultWeave.', 'vaultweave' ),
				'ordinary' => __( 'Upload complete. No new source protection was requested.', 'vaultweave' ),
				'complete' => __( 'Source protection is verified for this upload.', 'vaultweave' ),
				'failed'   => __( 'Source protection needs review. The original upload remains unchanged.', 'vaultweave' ),
			)
		);
	}

	/**
	 * Reads the exact finite submitted choice; identity stays request-local.
	 *
	 * @return array|WP_Error
	 */
	private static function vwv_input() {
		$choice = filter_input( INPUT_POST, 'vwv_source_choice', FILTER_UNSAFE_RAW );
		if ( null === $choice ) {
			return array( 'mode' => 'default' ); }
		$nonce         = filter_input( INPUT_POST, 'vwv_source_nonce', FILTER_UNSAFE_RAW );
		$revision      = filter_input( INPUT_POST, 'vwv_source_revision', FILTER_UNSAFE_RAW );
		$configuration = filter_input( INPUT_POST, 'vwv_source_configuration', FILTER_UNSAFE_RAW );
		if ( ! in_array( $choice, array( 'default', 'protect', 'ordinary' ), true ) || ! is_string( $nonce ) || ! wp_verify_nonce( $nonce, 'vwv_source_upload_choice' ) || ! is_string( $configuration ) || ! preg_match( '/^(0|[1-9][0-9]{0,9})$/D', $configuration ) || ! is_string( $revision ) ) {
			return self::vwv_error( 'choice' ); }
		$current = self::vwv_configuration();
		if ( is_wp_error( $current ) || $current['revision'] !== $revision || $current['configuration'] !== (int) $configuration ) {
			return self::vwv_error( 'changed' ); }
		return array( 'mode' => $choice );
	}

	/**
	 * Validates an explicit choice before native upload accepts bytes.
	 *
	 * @param array $file Native upload descriptor, returned unchanged on success.
	 * @return array
	 */
	public static function vwv_prefilter( array $file ) {
		self::$vwv_upload = array();
		$input            = self::vwv_input();
		if ( is_wp_error( $input ) ) {
			$file['error'] = $input->get_error_message();
			return $file; }
		if ( ! self::vwv_permission() ) {
			if ( 'default' !== $input['mode'] ) {
				$file['error'] = self::vwv_error( 'permission' )->get_error_message(); }
			return $file;
		}
		$config = self::vwv_configuration();
		if ( is_wp_error( $config ) || ( 'protect' === $input['mode'] && ( ! $config['enabled'] || is_wp_error( VWV_Source_Host::vwv_readiness() ) || is_wp_error( VWV_Source_Runtime::vwv_protection_context( 'protect', get_current_user_id(), 'media' ) ) ) ) ) {
			if ( 'protect' === $input['mode'] ) {
				$file['error'] = self::vwv_error( 'setup' )->get_error_message(); }
			return $file;
		}
		self::$vwv_upload = array(
			'mode'    => $input['mode'],
			'config'  => $config,
			'actor'   => get_current_user_id(),
			'session' => wp_get_session_token(),
		);
		return $file;
	}

	/**
	 * Binds a successful native local upload result within this request only.
	 *
	 * @param array  $result Native file/url/type result.
	 * @param string $context Native upload or sideload context.
	 * @return array
	 */
	public static function vwv_uploaded( array $result, $context ) {
		if ( 'upload' === $context && self::$vwv_upload && is_string( $result['file'] ?? null ) && ! isset( $result['error'] ) ) {
			self::$vwv_upload['file'] = wp_normalize_path( $result['file'] ); }
		return $result;
	}

	/**
	 * Captures only the actual newly inserted attachment for the native result.
	 *
	 * @param int $attachment New native ID.
	 * @return void
	 */
	public static function vwv_attached( $attachment ) {
		$intent = self::$vwv_upload;
		if ( ! $intent && self::vwv_permission( $attachment ) && true === ( VWV_Store::vwv_settings()['auto_protect'] ?? false ) ) {
			$config = self::vwv_configuration();
			if ( ! is_wp_error( $config ) ) {
				self::$vwv_failed = is_wp_error( self::vwv_bind( $attachment, 'default', $config ) ); }
			return;
		}
		if ( ! $intent || ! isset( $intent['file'] ) || ! self::vwv_permission( $attachment ) || (int) get_current_user_id() !== $intent['actor'] || wp_get_session_token() !== $intent['session'] || wp_normalize_path( get_attached_file( $attachment, true ) ) !== $intent['file'] ) {
			return; }
		self::$vwv_upload = array();
		self::$vwv_failed = is_wp_error( self::vwv_bind( $attachment, $intent['mode'], $intent['config'] ) );
	}

	/**
	 * Computes only the verified native original identity under current uploads.
	 *
	 * @param int $attachment Exact native attachment.
	 * @return string|WP_Error
	 */
	private static function vwv_identity( $attachment ) {
		$post = get_post( $attachment );
		$path = wp_attachment_is_image( $attachment ) ? wp_get_original_image_path( $attachment, true ) : get_attached_file( $attachment, true );
		if ( false === $path && ! self::vwv_metadata( $attachment ) ) {
			$path = get_attached_file( $attachment, true ); }
		$root = wp_get_upload_dir()['basedir'];
		if ( ! $post || 'attachment' !== $post->post_type || ! is_string( $path ) || ! is_file( $path ) || is_link( $path ) || ! VWV_Vault::vwv_contained( $path, $root ) || filesize( $path ) > 67108864 ) {
			return self::vwv_error( 'source' ); }
		$hash = hash_file( 'sha256', $path );
		return is_string( $hash ) ? VWV_Source_Runtime::vwv_digest( array( $attachment, (int) $post->post_author, wp_normalize_path( realpath( $path ) ), filesize( $path ), $hash ) ) : self::vwv_error( 'source' );
	}

	/**
	 * Captures current automatic selection without persisting account data.
	 *
	 * @return string
	 */
	private static function vwv_settings() {
		$settings = VWV_Store::vwv_settings();
		return VWV_Source_Runtime::vwv_digest( array_intersect_key( $settings, array_flip( array( 'auto_protect', 'auto_types', 'auto_roles' ) ) ) );
	}

	/**
	 * Reads exactly one bounded finite attachment receipt.
	 *
	 * @param int $attachment Actual native ID.
	 * @return array|WP_Error
	 */
	public static function vwv_receipt( $attachment ) {
		$rows = get_post_meta( $attachment, '_vwv_source_upload', false );
		if ( ! $rows ) {
			return array(); }
		$value = 1 === count( $rows ) ? $rows[0] : null;
		$keys  = array( 'schema', 'receipt', 'mode', 'root', 'revision', 'configuration', 'auto_settings', 'source_identity', 'generation', 'phase', 'job', 'payload_digest', 'reason', 'batch' );
		if ( ! is_array( $value ) || array_diff( array_keys( $value ), $keys ) || array_diff( $keys, array_keys( $value ) ) || strlen( wp_json_encode( $value ) ) > 4096 || 1 !== $value['schema'] || 'media' !== $value['root'] || ! in_array( $value['mode'], array( 'default', 'protect', 'ordinary' ), true ) || ! is_int( $value['configuration'] ) || $value['configuration'] < 0 || ! is_int( $value['job'] ) || $value['job'] < 0 || ! in_array( $value['phase'], array( 'awaiting_metadata', 'ready', 'queued', 'processing', 'complete', 'ordinary', 'review', 'queue_failed' ), true ) || ! is_string( $value['reason'] ) || ! preg_match( '/^[a-z0-9_]{0,64}$/D', $value['reason'] ) ) {
			return self::vwv_error( 'receipt' ); }
		foreach ( array(
			'receipt'         => 64,
			'revision'        => 32,
			'source_identity' => 64,
			'auto_settings'   => 64,
			'generation'      => 64,
			'payload_digest'  => 64,
			'batch'           => 64,
		) as $key => $length ) {
			if ( in_array( $key, array( 'auto_settings', 'generation', 'payload_digest', 'batch' ), true ) && '' === $value[ $key ] ) {
				continue; }
			if ( ! is_string( $value[ $key ] ) || ! preg_match( '/^[a-f0-9]{' . $length . '}$/D', $value[ $key ] ) ) {
				return self::vwv_error( 'receipt' ); }
		}
		if ( ( 'default' === $value['mode'] ) !== ( '' !== $value['auto_settings'] ) || ( in_array( $value['phase'], array( 'queued', 'processing', 'complete' ), true ) && ( $value['job'] < 1 || '' === $value['payload_digest'] || '' === $value['generation'] ) ) || ( 'awaiting_metadata' === $value['phase'] && ( 0 !== $value['job'] || '' !== $value['generation'] || '' !== $value['payload_digest'] || '' !== $value['batch'] ) ) ) {
			return self::vwv_error( 'receipt' ); }
		return $value;
	}

	/**
	 * Creates a new intent only from a genuine current native lifecycle callback.
	 *
	 * @param int    $attachment Native attachment.
	 * @param string $mode Reviewed finite mode.
	 * @param array  $config Current native revisions.
	 * @return array|WP_Error
	 */
	private static function vwv_bind( $attachment, $mode, array $config ) {
		$existing = self::vwv_receipt( $attachment );
		$identity = self::vwv_identity( $attachment );
		if ( is_wp_error( $existing ) || $existing || is_wp_error( $identity ) || ! self::vwv_permission( $attachment ) ) {
			return self::vwv_error( 'bind' ); }
		$value = array(
			'schema'          => 1,
			'receipt'         => bin2hex( random_bytes( 32 ) ),
			'mode'            => $mode,
			'root'            => 'media',
			'revision'        => $config['revision'],
			'configuration'   => $config['configuration'],
			'auto_settings'   => 'default' === $mode ? self::vwv_settings() : '',
			'source_identity' => $identity,
			'generation'      => '',
			'phase'           => 'ordinary' === $mode ? 'ordinary' : 'awaiting_metadata',
			'job'             => 0,
			'payload_digest'  => '',
			'reason'          => '',
			'batch'           => '',
		);
		if ( ! add_post_meta( $attachment, '_vwv_source_upload', wp_slash( $value ), true ) || self::vwv_receipt( $attachment ) !== $value ) {
			return self::vwv_error( 'save' ); }
		return $value;
	}

	/**
	 * Binds only core's authenticated, permission-approved attachment finalizer.
	 *
	 * @since 1.0.0
	 * @param mixed           $result Existing REST dispatch override.
	 * @param WP_REST_Request $request Current native request.
	 * @param string          $route Matched core route.
	 * @param array           $handler Actual selected core handler.
	 * @return mixed Existing dispatch result, unchanged.
	 */
	public static function vwv_finalize_dispatch( $result, $request, $route, $handler ) {
		$callback = $handler['callback'] ?? null;
		if ( ! doing_filter( 'rest_dispatch_request' ) || '/wp/v2/media/(?P<id>[\d]+)/finalize' !== $route || null !== $result || self::$vwv_finalize || ! $request instanceof WP_REST_Request || 'POST' !== $request->get_method() || ! is_array( $callback ) || 2 !== count( $callback ) || ! is_object( $callback[0] ) || 'WP_REST_Attachments_Controller' !== get_class( $callback[0] ) || 'finalize_item' !== $callback[1] || ( $handler['permission_callback'] ?? null ) !== array( $callback[0], 'edit_media_item_permissions_check' ) ) {
			return $result; }
		$attachment = (int) $request['id'];
		if ( $attachment < 1 || '/wp/v2/media/' . $attachment . '/finalize' !== $request->get_route() || ! self::vwv_permission( $attachment ) ) {
			return $result; }
		$receipt = self::vwv_receipt( $attachment );
		if ( ! is_array( $receipt ) || 'awaiting_metadata' !== ( $receipt['phase'] ?? null ) || self::vwv_identity( $attachment ) !== $receipt['source_identity'] ) {
			return $result; }
		self::$vwv_finalize = array(
			'request'    => $request,
			'attachment' => $attachment,
			'actor'      => get_current_user_id(),
			'session'    => wp_get_session_token(),
			'receipt'    => $receipt,
		);
		return $result;
	}

	/**
	 * Releases only the matching finalizer frame and rejects failed callbacks.
	 *
	 * @since 1.0.0
	 * @param mixed           $response Actual REST callback result.
	 * @param array           $handler Actual selected core handler.
	 * @param WP_REST_Request $request Completed native request.
	 * @return mixed Actual response without alteration.
	 */
	public static function vwv_finalize_finished( $response, $handler, $request ) {
		if ( ( self::$vwv_finalize['request'] ?? null ) !== $request ) {
			return $response; }
		if ( ! $response instanceof WP_REST_Response || 200 > $response->get_status() || 300 <= $response->get_status() ) {
			unset( self::$vwv_ready[ self::$vwv_finalize['attachment'] ] );
		}
		self::$vwv_finalize = array();
		return $response;
	}

	/**
	 * Rechecks the exact current native finalizer before accepting update metadata.
	 *
	 * @since 1.0.0
	 * @param int $attachment Exact attachment receiving metadata.
	 * @return bool Whether its post-permission frame and receipt remain current.
	 */
	private static function vwv_finalizing( $attachment ) {
		$frame = self::$vwv_finalize;
		return $frame && $frame['attachment'] === $attachment && get_current_user_id() === $frame['actor'] && wp_get_session_token() === $frame['session'] && self::vwv_receipt( $attachment ) === $frame['receipt'] && self::vwv_identity( $attachment ) === $frame['receipt']['source_identity'];
	}

	/**
	 * Captures a native final create/update filter without changing metadata.
	 *
	 * @param array  $metadata Native returned metadata.
	 * @param int    $attachment Native attachment.
	 * @param string $context Native create/update context.
	 * @return void
	 */
	public static function vwv_generated( $metadata, $attachment, $context ) {
		if ( ! is_int( $attachment ) || $attachment < 1 || ! is_array( $metadata ) || ! self::vwv_permission( $attachment ) || ( 'create' !== $context && ( 'update' !== $context || ( ( self::$vwv_resume['attachment'] ?? 0 ) !== $attachment && ! self::vwv_finalizing( $attachment ) ) ) ) ) {
			return; }
		$receipt = self::vwv_receipt( $attachment );
		if ( ! is_array( $receipt ) || 'awaiting_metadata' !== ( $receipt['phase'] ?? null ) ) {
			return; }
		self::$vwv_ready[ $attachment ] = array(
			'metadata' => VWV_Source_Runtime::vwv_digest( $metadata ),
			'session'  => wp_get_session_token(),
			'actor'    => get_current_user_id(),
		);
	}

	/**
	 * Verifies the genuine native AJAX resume before the core callback runs.
	 *
	 * @return void
	 */
	public static function vwv_resume() {
		if ( ! wp_doing_ajax() || ! doing_action( 'wp_ajax_media-create-image-subsizes' ) || false === check_ajax_referer( 'media-form', false, false ) ) {
			return; }
		$attachment = filter_input( INPUT_POST, 'attachment_id', FILTER_VALIDATE_INT );
		if ( ! is_int( $attachment ) || ! self::vwv_permission( $attachment ) || ! wp_attachment_is_image( $attachment ) ) {
			return; }
		$receipt = self::vwv_receipt( $attachment );
		if ( is_array( $receipt ) && 'awaiting_metadata' === ( $receipt['phase'] ?? null ) && self::vwv_identity( $attachment ) === $receipt['source_identity'] ) {
			self::$vwv_resume = array(
				'attachment' => $attachment,
				'actor'      => get_current_user_id(),
				'session'    => wp_get_session_token(),
			);
		}
	}

	/**
	 * Drains every accepted candidate through bounded existing native Jobs.
	 *
	 * @return array Safe per-attachment outcomes.
	 */
	public static function vwv_automatic() {
		$ready           = self::$vwv_ready;
		self::$vwv_ready = array();
		if ( self::$vwv_resume ) {
			$resume                           = self::$vwv_resume;
			$ready[ $resume['attachment'] ] ??= $resume + array( 'metadata' => VWV_Source_Runtime::vwv_digest( self::vwv_metadata( $resume['attachment'] ) ) );
		}
		self::$vwv_resume = array();
		$result           = array();
		foreach ( $ready as $attachment => $proof ) {
			$receipt  = self::vwv_receipt( $attachment );
			$metadata = self::vwv_metadata( $attachment );
			if ( ! is_array( $receipt ) || 'awaiting_metadata' !== ( $receipt['phase'] ?? null ) || get_current_user_id() !== $proof['actor'] || wp_get_session_token() !== $proof['session'] || ! self::vwv_permission( $attachment ) || ! is_array( $metadata ) || VWV_Source_Runtime::vwv_digest( $metadata ) !== $proof['metadata'] || ( wp_attachment_is_image( $attachment ) && wp_get_missing_image_subsizes( $attachment ) ) ) {
				$result[ $attachment ] = self::vwv_error( 'metadata' );
				continue; }
			$current = self::vwv_current( $attachment, $receipt );
			if ( is_wp_error( $current ) ) {
				$result[ $attachment ] = $current;
				continue; }
			$next               = $receipt;
			$next['generation'] = VWV_Source_Runtime::vwv_digest( $metadata );
			$next['phase']      = self::vwv_selected( $attachment, $receipt ) ? 'ready' : 'ordinary';
			if ( ! VWV_Store::vwv_compare_metadata( $attachment, '_vwv_source_upload', $next, $receipt ) ) {
				$result[ $attachment ] = self::vwv_error( 'changed' );
				continue; }
			$result[ $attachment ] = 'ready' === $next['phase'] ? VWV_Source_Runtime::vwv_media_queue( $attachment, $next ) : array( 'phase' => 'ordinary' );
		}
		return $result;
	}

	/**
	 * Selects explicit or exact current automatic customer intent.
	 *
	 * @param int   $attachment Native attachment.
	 * @param array $receipt Current receipt.
	 * @return bool
	 */
	private static function vwv_selected( $attachment, array $receipt ) {
		if ( 'default' !== $receipt['mode'] ) {
			return 'protect' === $receipt['mode']; }
		$settings = VWV_Store::vwv_settings();
		$post     = get_post( $attachment );
		$user     = $post ? get_userdata( $post->post_author ) : false;
		$type     = strtolower( pathinfo( get_attached_file( $attachment, true ), PATHINFO_EXTENSION ) );
		return true === ( $settings['auto_protect'] ?? false ) && $user && get_current_user_id() === (int) $post->post_author && in_array( $type, $settings['auto_types'] ?? array(), true ) && (bool) array_intersect( $user->roles, $settings['auto_roles'] ?? array() );
	}

	/**
	 * Rechecks actual original, owner, settings and source revision.
	 *
	 * @param int   $attachment Native attachment.
	 * @param array $receipt Current bounded receipt.
	 * @return true|WP_Error
	 */
	public static function vwv_current( $attachment, array $receipt ) {
		$config = self::vwv_configuration();
		if ( is_wp_error( $config ) || $config['revision'] !== $receipt['revision'] || $config['configuration'] !== $receipt['configuration'] || self::vwv_identity( $attachment ) !== $receipt['source_identity'] || ( 'default' === $receipt['mode'] && self::vwv_settings() !== $receipt['auto_settings'] ) ) {
			return self::vwv_error( 'changed' ); }
		if ( '' !== $receipt['generation'] && VWV_Source_Runtime::vwv_digest( self::vwv_metadata( $attachment ) ) !== $receipt['generation'] ) {
			return self::vwv_error( 'generation' ); }
		return true;
	}

	/**
	 * Returns only current authorized attachment progress without private facts.
	 *
	 * @param int $attachment Actual native attachment.
	 * @return array|WP_Error
	 */
	public static function vwv_status( $attachment ) {
		if ( ! self::vwv_permission( $attachment ) ) {
			return self::vwv_error( 'permission' ); }
		$value = self::vwv_receipt( $attachment );
		if ( is_array( $value ) && $value && is_wp_error( self::vwv_current( $attachment, $value ) ) ) {
			return self::vwv_error( 'changed' ); }
		return is_array( $value ) && $value ? array_intersect_key( $value, array_flip( array( 'phase', 'reason', 'job' ) ) ) : self::vwv_error( 'missing' );
	}

	/**
	 * Serves the scoped nonce-protected current-account progress action.
	 *
	 * @return void
	 */
	public static function vwv_handle_status() {
		if ( false === check_ajax_referer( 'vwv_source_upload_status', 'nonce', false ) ) {
			wp_send_json_error( array( 'message' => self::vwv_error( 'permission' )->get_error_message() ), 403 ); }
		$id     = filter_input( INPUT_POST, 'attachment', FILTER_VALIDATE_INT );
		$result = is_int( $id ) ? self::vwv_status( $id ) : self::vwv_error( 'input' );
		if ( is_wp_error( $result ) ) {
			wp_send_json_error( array( 'message' => $result->get_error_message() ), 403 ); }
		wp_send_json_success( $result );
	}

	/**
	 * Warns about actual request-local capture failures without exposing uploads.
	 *
	 * @return void
	 */
	public static function vwv_warning() {
		if ( ( self::$vwv_upload || self::$vwv_failed ) && current_user_can( 'upload_files' ) ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'An upload protection choice has not reached a verified native attachment. Review the upload before assuming protection.', 'vaultweave' ) . '</p></div>'; }
	}
	/**
	 * Normalizes core's absent nonimage metadata only after lifecycle proof.
	 *
	 * @param int $attachment Actual native attachment.
	 * @return array|false
	 */
	private static function vwv_metadata( $attachment ) {
		$metadata = wp_get_attachment_metadata( $attachment );
		return false === $metadata && ! wp_attachment_is_image( $attachment ) ? array() : $metadata;
	}
}
