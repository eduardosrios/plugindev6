<?php
/**
 * Claimed remote operations and verified private local assembly.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Composes the existing remote, admission, jobs and import engines.
 *
 * @since 1.0.0
 */
final class VWV_Remote_Runtime {

	/**
	 * Trusted request-local native authority and private storage bridges.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static array $vwv_bridges = array();

	/**
	 * Actual current worker facts, never reconstructed from browser values.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static array $vwv_worker = array();

	/**
	 * Prevents duplicate registration in the current request.
	 *
	 * @since 1.0.0
	 * @var bool
	 */
	private static bool $vwv_registered = false;

	/**
	 * Exact native verification response objects for this request only.
	 *
	 * @since 1.0.0
	 * @var array
	 */
	private static array $vwv_verification = array();

	/**
	 * Registers existing configuration controls and the actual Jobs handler.
	 *
	 * @since 1.0.0
	 * @return true|WP_Error Registration outcome.
	 */
	public static function vwv_register(): true|WP_Error {
		if ( self::$vwv_registered ) {
			return true;
		}
		$result = VWV_Jobs::vwv_register_handler( 'vwv_remote', array( self::class, 'vwv_prepare' ), array( self::class, 'vwv_execute' ), false );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		add_action( 'vwv_admin_integrations', array( VWV_Remote::class, 'vwv_render' ) );
		add_action( 'vwv_admin_integrations', array( self::class, 'vwv_render' ), 20 );
		add_action( 'admin_notices', array( VWV_Remote::class, 'vwv_render_warnings' ) );
		add_action( 'admin_post_vwv_remote_save', array( self::class, 'vwv_settings_action' ) );
		add_action( 'admin_post_vwv_remote_runtime', array( self::class, 'vwv_action' ) );
		add_action( 'admin_post_vwv_remote_oauth', array( self::class, 'vwv_oauth_action' ) );
		add_action( 'rest_api_init', array( self::class, 'vwv_routes' ) );
		add_filter( 'rest_pre_serve_request', array( self::class, 'vwv_serve_verification' ), 10, 4 );
		self::$vwv_registered = true;
		return true;
	}

	/**
	 * Installs only trusted PHP bridges; credentials remain in VWV_Remote.
	 *
	 * @since 1.0.0
	 * @param array $bridges Named authorize, workspace, reader, boundary and reconcile callbacks; optional retire callback.
	 * @return true|WP_Error Configuration result.
	 */
	public static function vwv_set_bridges( array $bridges ): true|WP_Error {
		if ( self::$vwv_worker ) {
			return self::vwv_error( 'active' );
		}
		foreach ( $bridges as $name => $callback ) {
			if ( ! in_array( $name, array( 'authorize', 'workspace', 'reader', 'boundary', 'reconcile', 'retire' ), true ) || ! is_callable( $callback ) ) {
				return self::vwv_error( 'bridge' );
			}
		}
		self::$vwv_bridges = $bridges;
		return true;
	}

	/**
	 * Issues a connection selection for actual server-validated watch/CDN controls.
	 *
	 * @since 1.0.0
	 * @param string $provider Configured approved connection.
	 * @param string $nonce Actual manager nonce.
	 * @return string|WP_Error Bound short-lived control selection.
	 */
	public static function vwv_control_selection( string $provider, string $nonce ): string|WP_Error {
		if ( ! self::vwv_admin( $nonce ) ) {
			return self::vwv_error( 'permission' );
		}
		$current = self::vwv_connection( $provider );
		return is_wp_error( $current ) ? $current : self::vwv_selection(
			array(
				'provider' => $provider,
				'binding'  => $current['binding'],
				'kind'     => 'connection',
				'source'   => array(),
			)
		);
	}

	/**
	 * Reconciles only a missing child-job association, never an unknown effect.
	 *
	 * @since 1.0.0
	 * @param string $receipt Existing immutable operation.
	 * @param int    $revision Exact displayed revision.
	 * @param string $nonce Actual manager nonce.
	 * @return array|WP_Error Safe resumed scheduling result.
	 */
	public static function vwv_resume( string $receipt, int $revision, string $nonce ): array|WP_Error {
		if ( ! self::vwv_admin( $nonce ) ) {
			return self::vwv_error( 'permission' );
		}
		$op = self::vwv_operation( $receipt );
		if ( is_wp_error( $op ) || $op['revision'] !== $revision || '' !== $op['effect'] || 0 !== $op['job'] || in_array( $op['status'], array( 'complete', 'uncertain', 'cancelled' ), true ) ) {
			return self::vwv_error( 'reconciliation_required' );
		}
		$result = self::vwv_schedule( $op );
		return is_wp_error( $result ) ? $result : self::vwv_status( $receipt );
	}

	/**
	 * Resolves uncertain effects only through exact native stopped-worker evidence.
	 *
	 * @since 1.0.0
	 * @param string $receipt Existing immutable operation.
	 * @param int    $revision Exact current revision.
	 * @param string $nonce Actual manager nonce.
	 * @return array|WP_Error Stopped operation, without completion or rollback claims.
	 */
	public static function vwv_reconcile( string $receipt, int $revision, string $nonce ): array|WP_Error {
		if ( ! self::vwv_admin( $nonce ) ) {
			return self::vwv_error( 'permission' );
		}
		$op = self::vwv_operation( $receipt );
		if ( is_wp_error( $op ) || $op['revision'] !== $revision || '' === $op['effect'] ) {
			return self::vwv_error( 'reconciliation_required' );
		}
		$proof = self::vwv_bridge( 'reconcile', array( $op ) );
		if ( is_wp_error( $proof ) || true !== ( $proof['worker_stopped'] ?? null ) || ( $proof['receipt'] ?? '' ) !== $receipt || ( $proof['revision'] ?? null ) !== $revision || ( $proof['effect'] ?? '' ) !== $op['effect'] || ! in_array( $proof['outcome'] ?? '', array( 'applied', 'not_applied' ), true ) ) {
			return self::vwv_error( 'reconciliation_required' );
		}
		$next           = $op;
		$next['status'] = 'cancelled';
		$next['reason'] = 'reviewed_' . $proof['outcome'] . '_effect';
		$next['effect'] = '';
		$next['phase']  = 'reviewed_effect';
		$result         = self::vwv_replace( $op, $next );
		return is_wp_error( $result ) ? $result : self::vwv_status( $receipt );
	}

	/**
	 * Runs the existing secret-preserving facade controller on its native action.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_settings_action(): void {
		$request  = isset( $_POST ) && is_array( $_POST ) ? wp_unslash( $_POST ) : array();
		$provider = is_string( $request['provider'] ?? null ) ? sanitize_key( $request['provider'] ) : '';
		check_admin_referer( 'vwv_remote_' . $provider );
		$result = VWV_Remote::vwv_action( $request );
		self::vwv_response( $result );
	}

	/**
	 * Completes actual session-bound OAuth without a new credential store.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_oauth_action(): void {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			self::vwv_response( self::vwv_error( 'permission' ) );
			return;
		}
		$method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( 'post' === $method ) {
			check_admin_referer( 'vwv_remote_oauth' );
			$provider = isset( $_POST['provider'] ) && is_string( $_POST['provider'] ) ? sanitize_key( wp_unslash( $_POST['provider'] ) ) : '';
			$state    = isset( $_POST['state'] ) && is_string( $_POST['state'] ) ? sanitize_text_field( wp_unslash( $_POST['state'] ) ) : '';
			$code     = isset( $_POST['code'] ) && is_string( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '';
			self::vwv_response( VWV_Remote::vwv_callback( $provider, $state, $code ) );
			return;
		}
		$provider = isset( $_GET['provider'] ) && is_string( $_GET['provider'] ) ? sanitize_key( wp_unslash( $_GET['provider'] ) ) : '';
		$state    = isset( $_GET['state'] ) && is_string( $_GET['state'] ) ? sanitize_text_field( wp_unslash( $_GET['state'] ) ) : '';
		$code     = isset( $_GET['code'] ) && is_string( $_GET['code'] ) ? sanitize_text_field( wp_unslash( $_GET['code'] ) ) : '';
		nocache_headers();
		$form = '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="vwv_remote_oauth"><input type="hidden" name="provider" value="' . esc_attr( $provider ) . '"><input type="hidden" name="state" value="' . esc_attr( $state ) . '"><input type="hidden" name="code" value="' . esc_attr( $code ) . '">' . wp_nonce_field( 'vwv_remote_oauth', '_wpnonce', false, false ) . '<button type="submit">' . esc_html__( 'Complete account connection', 'vaultweave' ) . '</button></form>';
		wp_die( wp_kses( $form, self::vwv_html() ), esc_html__( 'Connect remote account', 'vaultweave' ), array( 'response' => 200 ) );
	}

	/**
	 * Parses the scoped native manager action without accepting browser authority.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_action(): void {
		check_admin_referer( 'vwv_remote_runtime' );
		$nonce = isset( $_POST['_wpnonce'] ) && is_string( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';
		if ( ! self::vwv_admin( $nonce ) ) {
			self::vwv_response( self::vwv_error( 'permission' ) );
			return;
		}
		$command   = isset( $_POST['command'] ) && is_string( $_POST['command'] ) ? sanitize_key( wp_unslash( $_POST['command'] ) ) : '';
		$provider  = isset( $_POST['provider'] ) && is_string( $_POST['provider'] ) ? sanitize_key( wp_unslash( $_POST['provider'] ) ) : '';
		$selection = isset( $_POST['selection'] ) && is_string( $_POST['selection'] ) ? sanitize_text_field( wp_unslash( $_POST['selection'] ) ) : '';
		$receipt   = isset( $_POST['receipt'] ) && is_string( $_POST['receipt'] ) ? sanitize_text_field( wp_unslash( $_POST['receipt'] ) ) : '';
		if ( in_array( $command, array( 'status', 'resume', 'review' ), true ) ) {
			$revision = isset( $_POST['revision'] ) && is_string( $_POST['revision'] ) ? sanitize_text_field( wp_unslash( $_POST['revision'] ) ) : '';
			if ( ! self::vwv_hex( $receipt, 64 ) || ! preg_match( '/^[1-9][0-9]{0,8}$/D', $revision ) ) {
				self::vwv_response( self::vwv_error( 'input' ) );
				return;
			}
			$result = match ( $command ) {
				'resume' => self::vwv_resume( $receipt, (int) $revision, $nonce ),
				'review' => self::vwv_reconcile( $receipt, (int) $revision, $nonce ),
				default => self::vwv_status( $receipt ),
			};
			self::vwv_response( $result );
			return;
		}
		if ( 'browse' === $command ) {
			self::vwv_response( self::vwv_browse( $provider, $selection, $nonce ) );
			return;
		}
		$target = array();
		if ( in_array( $command, array( 'mirror', 'remote_delete' ), true ) ) {
			$file    = isset( $_POST['file'] ) && is_string( $_POST['file'] ) ? sanitize_text_field( wp_unslash( $_POST['file'] ) ) : '';
			$version = isset( $_POST['version'] ) && is_string( $_POST['version'] ) ? sanitize_text_field( wp_unslash( $_POST['version'] ) ) : '';
			$member  = isset( $_POST['member'] ) && is_string( $_POST['member'] ) ? sanitize_text_field( wp_unslash( $_POST['member'] ) ) : '';
			$intent  = isset( $_POST['intent'] ) && is_string( $_POST['intent'] ) ? sanitize_key( wp_unslash( $_POST['intent'] ) ) : '';
			$confirm = isset( $_POST['confirm_effect'] ) && is_string( $_POST['confirm_effect'] ) ? sanitize_text_field( wp_unslash( $_POST['confirm_effect'] ) ) : '';
			if ( ! preg_match( '/^[1-9][0-9]{0,8}$/D', $file ) || ( '' !== $version && ! self::vwv_hex( $version, 24 ) ) || ( '' !== $member && ! self::vwv_hex( $member, 24 ) ) || ! in_array( $intent, array( 'create', 'replace', 'delete' ), true ) || ( 'create' !== $intent && '1' !== $confirm ) || ( 'remote_delete' === $command ) !== ( 'delete' === $intent ) ) {
				self::vwv_response( self::vwv_error( 'target' ) );
				return;
			}
			$target = array(
				'file'   => (int) $file,
				'intent' => $intent,
			);
			if ( '' !== $version ) {
				$target['version'] = $version;
			}
			if ( '' !== $member ) {
				$target['member'] = $member;
			}
		}
		if ( 'invalidate' === $command ) {
			$file    = isset( $_POST['file'] ) && is_string( $_POST['file'] ) ? sanitize_text_field( wp_unslash( $_POST['file'] ) ) : '';
			$version = isset( $_POST['version'] ) && is_string( $_POST['version'] ) ? sanitize_text_field( wp_unslash( $_POST['version'] ) ) : '';
			$member  = isset( $_POST['member'] ) && is_string( $_POST['member'] ) ? sanitize_text_field( wp_unslash( $_POST['member'] ) ) : '';
			$confirm = isset( $_POST['confirm_effect'] ) && is_string( $_POST['confirm_effect'] ) ? sanitize_text_field( wp_unslash( $_POST['confirm_effect'] ) ) : '';
			if ( 'cloudfront' !== $provider || ! preg_match( '/^[1-9][0-9]{0,8}$/D', $file ) || ( '' !== $version && ! self::vwv_hex( $version, 24 ) ) || ( '' !== $member && ! self::vwv_hex( $member, 24 ) ) || '1' !== $confirm ) {
				self::vwv_response( self::vwv_error( 'target' ) );
				return;
			}
			$target = array( 'file' => (int) $file );
			if ( '' !== $version ) {
				$target['version'] = $version;
			}
			if ( '' !== $member ) {
				$target['member'] = $member;
			}
			$selection = self::vwv_control_selection( $provider, $nonce );
		}
		if ( in_array( $command, array( 'watch', 'watch_renew', 'watch_stop', 'changes' ), true ) ) {
			$selection = self::vwv_control_selection( $provider, $nonce );
			if ( 'watch_stop' === $command && isset( $_POST['watch_ticket'] ) && is_string( $_POST['watch_ticket'] ) ) {
				$target['watch_ticket'] = sanitize_text_field( wp_unslash( $_POST['watch_ticket'] ) );
			}
		}
		if ( ! in_array( $command, array( 'import', 'mirror', 'remote_delete', 'watch', 'watch_renew', 'watch_stop', 'changes', 'invalidate' ), true ) ) {
			self::vwv_response( self::vwv_error( 'operation' ) );
			return;
		}
		self::vwv_response( is_wp_error( $selection ) ? $selection : self::vwv_queue( $command, $selection, $target, $nonce ) );
	}

	/**
	 * Renders actionable exact-resource choices from an actual safe browse result.
	 *
	 * @since 1.0.0
	 * @param array|WP_Error $result Actual operation outcome.
	 * @return void
	 */
	private static function vwv_response( array|WP_Error $result ): void {
		nocache_headers();
		if ( is_wp_error( $result ) ) {
			wp_die(
				esc_html( $result->get_error_message() ),
				esc_html__( 'Remote files', 'vaultweave' ),
				array(
					'response'  => 400,
					'back_link' => true,
				)
			);
			return;
		}
		$markup = '<div class="vwv-admin wrap"><h1>' . esc_html__( 'Remote files', 'vaultweave' ) . '</h1>';
		if ( isset( $result['url'] ) && is_string( $result['url'] ) ) {
			$markup .= '<p><a href="' . esc_url( $result['url'] ) . '">' . esc_html__( 'Continue account authorization', 'vaultweave' ) . '</a></p>';
		} elseif ( isset( $result['items'] ) && is_array( $result['items'] ) ) {
			foreach ( $result['items'] as $item ) {
				$markup .= '<section class="vwv-panel"><h2>' . esc_html( $item['name'] ) . '</h2>';
				$markup .= self::vwv_form( 'folder' === $item['kind'] ? 'browse' : 'import', $result['provider'], $item['selection'], $item['name'] );
				if ( in_array( $result['provider'], array( 'drive', 'dropbox', 'onedrive' ), true ) ) {
					if ( 'folder' === $item['kind'] ) {
						$markup .= self::vwv_source_form( $result['provider'], $item['selection'], 'create' );
					} else {
						$markup .= self::vwv_source_form( $result['provider'], $item['selection'], 'replace' );
						$markup .= self::vwv_source_form( $result['provider'], $item['selection'], 'delete' );
					}
				}
				$markup .= '</section>';
			}
			if ( '' !== $result['next'] ) {
				$markup .= self::vwv_form( 'browse', $result['provider'], $result['next'], __( 'Next page', 'vaultweave' ) );
			}
		} else {
			$markup .= '<p>' . esc_html__( 'The operation was recorded. Review its current status before relying on remote or local publication.', 'vaultweave' ) . '</p>';
			if ( isset( $result['receipt'], $result['revision'], $result['provider'], $result['status'] ) ) {
				$markup .= self::vwv_status_html( $result );
			}
		}
		$markup .= '<p><a href="' . esc_url( admin_url( 'admin.php?page=vwv-integrations' ) ) . '">' . esc_html__( 'Return to Integrations', 'vaultweave' ) . '</a></p></div>';
		$modal   = '<div class="vwv-modal-backdrop" data-vwv-modal hidden><section class="vwv-modal" role="dialog" aria-modal="true" aria-labelledby="vwv-remote-confirm-title" aria-describedby="vwv-remote-confirm-description" tabindex="-1"><div class="vwv-modal-header"><h2 id="vwv-remote-confirm-title">' . esc_html__( 'Confirm remote operation', 'vaultweave' ) . '</h2><button type="button" data-vwv-close class="vwv-modal-close" aria-label="' . esc_attr__( 'Close confirmation', 'vaultweave' ) . '">' . esc_html__( 'Close', 'vaultweave' ) . '</button></div><p id="vwv-remote-confirm-description" data-vwv-modal-message></p><p data-vwv-modal-result role="status" aria-live="polite" hidden></p><div class="vwv-modal-actions"><button type="button" class="vwv-button vwv-button-secondary" data-vwv-close>' . esc_html__( 'Cancel', 'vaultweave' ) . '</button><button type="button" class="vwv-button vwv-button-danger" data-vwv-modal-confirm>' . esc_html__( 'Continue', 'vaultweave' ) . '</button></div></section></div>';
		$markup  = substr( $markup, 0, -6 ) . $modal . '</div>';
		if ( is_callable( array( 'VWV_Admin', 'vwv_assets' ) ) ) {
			VWV_Admin::vwv_assets( 'vwv-remote' );
		}
		echo '<!doctype html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>' . esc_html__( 'Remote files', 'vaultweave' ) . '</title>';
		wp_print_styles( 'vwv-admin' );
		echo '</head><body>';
		echo wp_kses( $markup, self::vwv_html() );
		wp_print_scripts( 'vwv-admin' );
		echo '</body></html>';
		exit;
	}

	/**
	 * Builds one native nonce-protected resource action without inline JavaScript.
	 *
	 * @since 1.0.0
	 * @param string $command Exact allowed operation.
	 * @param string $provider Approved provider.
	 * @param string $selection Signed resource or empty for root browse.
	 * @param string $label Visible actual resource name/action.
	 * @return string Escaped native form.
	 */
	private static function vwv_form( string $command, string $provider, string $selection, string $label ): string {
		return '<form class="vwv-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="vwv_remote_runtime"><input type="hidden" name="vwv_operation" value="remote_' . esc_attr( $command ) . '"><input type="hidden" name="command" value="' . esc_attr( $command ) . '"><input type="hidden" name="provider" value="' . esc_attr( $provider ) . '"><input type="hidden" name="selection" value="' . esc_attr( $selection ) . '">' . wp_nonce_field( 'vwv_remote_runtime', '_wpnonce', false, false ) . '<button class="vwv-button vwv-button-secondary" type="submit">' . esc_html( $label ) . '</button></form>';
	}

	/**
	 * Adds actual bounded browse/watch controls beside existing connection forms.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_render(): void {
		$settings = VWV_Remote::vwv_settings();
		$state    = VWV_Admission::vwv_read();
		if ( is_wp_error( $settings ) || is_wp_error( $state ) ) {
			return;
		}
		echo '<section class="vwv-panel"><h2>' . esc_html__( 'Remote files', 'vaultweave' ) . '</h2><p>' . esc_html__( 'Browse an approved source, import a selected file, or send a protected local member. Local originals remain. Account setup and live validation are still required.', 'vaultweave' ) . '</p>';
		foreach ( $settings as $provider => $connection ) {
			if ( true !== ( $connection['config']['enabled'] ?? false ) ) {
				continue;
			}
			echo '<h3>' . esc_html( VWV_Remote::vwv_providers()[ $provider ]['name'] ) . '</h3>';
			if ( 'cloudfront' === $provider ) {
				echo wp_kses( self::vwv_invalidation_form(), self::vwv_html() );
				continue;
			}
			echo wp_kses( self::vwv_form( 'browse', $provider, '', __( 'Browse files', 'vaultweave' ) ), self::vwv_html() );
			if ( in_array( $provider, array( 'drive', 'dropbox', 'onedrive', 'github' ), true ) ) {
				echo wp_kses( self::vwv_form( 'changes', $provider, '', __( 'Check changes now', 'vaultweave' ) ), self::vwv_html() );
			}
			if ( 'dropbox' === $provider ) {
				echo '<p>' . esc_html__( 'Dropbox uses polling. Its verified webhook is a change hint; checking changes remains necessary.', 'vaultweave' ) . '</p>';
			}
			if ( in_array( $provider, array( 'drive', 'onedrive' ), true ) ) {
				$watch = $state['remote']['providers'][ $provider ]['watch'] ?? array();
				if ( empty( $watch['ticket'] ) && empty( $watch['retiring'] ) ) {
					echo wp_kses( self::vwv_form( 'watch', $provider, '', __( 'Start change notifications', 'vaultweave' ) ), self::vwv_html() );
				}
				if ( isset( $watch['ticket'] ) && empty( $watch['pending'] ) ) {
					echo wp_kses( self::vwv_form( 'watch_renew', $provider, '', __( 'Renew change notifications', 'vaultweave' ) ), self::vwv_html() );
				}
				$rows = $watch['retiring'] ?? array();
				if ( isset( $watch['ticket'] ) ) {
					unset( $watch['retiring'] );
					array_unshift( $rows, $watch );
				}
				foreach ( array_slice( $rows, 0, 3 ) as $row ) {
					if ( ! self::vwv_hex( $row['ticket'] ?? null, 32 ) || ! is_int( $row['expires'] ?? null ) ) {
						continue;
					}
					/* translators: %s: channel expiry date and time in UTC. */
					echo '<p>' . esc_html( ! empty( $row['pending'] ) ? __( 'Channel acknowledgement is unknown; review before retrying.', 'vaultweave' ) : sprintf( __( 'Channel expiry: %s UTC. Expiry alone does not confirm it was stopped.', 'vaultweave' ), gmdate( 'Y-m-d H:i:s', $row['expires'] ) ) ) . '</p>';
					if ( empty( $row['pending'] ) ) {
						echo wp_kses( self::vwv_fields( self::vwv_form( 'watch_stop', $provider, '', __( 'Stop this channel', 'vaultweave' ) ), array( 'watch_ticket' => $row['ticket'] ) ), self::vwv_html() );
					}
				}
			}
			if ( in_array( $provider, array( 'drive', 'dropbox', 'onedrive', 's3', 'r2', 'wasabi', 'digitalocean' ), true ) && in_array( $connection['config']['mode'], array( 'upload', 'bidirectional' ), true ) ) {
				$selection = self::vwv_control_selection( $provider, wp_create_nonce( 'vwv_remote_runtime' ) );
				if ( ! is_wp_error( $selection ) ) {
					echo wp_kses( self::vwv_source_form( $provider, $selection, 'create' ), self::vwv_html() );
				}
			}
		}
		echo '<h3>' . esc_html__( 'Recent operations', 'vaultweave' ) . '</h3>';
		$operations = array_reverse( $state['remote_runtime']['operations'] ?? array(), true );
		foreach ( array_slice( $operations, 0, 20, true ) as $receipt => $operation ) {
			$status = self::vwv_status( $receipt );
			if ( ! is_wp_error( $status ) ) {
				echo wp_kses( self::vwv_status_html( $status ), self::vwv_html() );
			}
		}
		echo '</section>';
	}

	/**
	 * Allows only authored native forms and ordinary safe presentation elements.
	 *
	 * @since 1.0.0
	 * @return array Exact safe markup policy.
	 */
	private static function vwv_html(): array {
		return array(
			'div'      => array(
				'class'          => true,
				'data-vwv-modal' => true,
				'hidden'         => true,
			),
			'section'  => array(
				'class'            => true,
				'role'             => true,
				'aria-modal'       => true,
				'aria-labelledby'  => true,
				'aria-describedby' => true,
				'tabindex'         => true,
			),
			'h1'       => array(),
			'h2'       => array( 'id' => true ),
			'h3'       => array(),
			'p'        => array(
				'id'                     => true,
				'role'                   => true,
				'aria-live'              => true,
				'hidden'                 => true,
				'data-vwv-modal-message' => true,
				'data-vwv-modal-result'  => true,
			),
			'dl'       => array(),
			'dt'       => array(),
			'dd'       => array(),
			'a'        => array( 'href' => true ),
			'fieldset' => array(),
			'legend'   => array(),
			'label'    => array( 'for' => true ),
			'form'     => array(
				'class'  => true,
				'method' => true,
				'action' => true,
			),
			'input'    => array(
				'type'      => true,
				'name'      => true,
				'value'     => true,
				'id'        => true,
				'required'  => true,
				'min'       => true,
				'step'      => true,
				'maxlength' => true,
				'pattern'   => true,
			),
			'button'   => array(
				'class'                  => true,
				'type'                   => true,
				'aria-label'             => true,
				'data-vwv-confirm'       => true,
				'data-vwv-close'         => true,
				'data-vwv-modal-confirm' => true,
			),
		);
	}

	/**
	 * Calls a native bridge without converting missing authority into success.
	 *
	 * @since 1.0.0
	 * @param string $name Exact trusted bridge name.
	 * @param array  $arguments Typed arguments for that bridge.
	 * @return array|WP_Error Actual native result.
	 */
	private static function vwv_bridge( string $name, array $arguments ): array|WP_Error {
		if ( ! isset( self::$vwv_bridges[ $name ] ) ) {
			return self::vwv_error( 'setup_' . $name );
		}
		try {
			$result = call_user_func_array( self::$vwv_bridges[ $name ], $arguments );
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'bridge_' . $name );
		}
		return is_array( $result ) || is_wp_error( $result ) ? $result : self::vwv_error( 'bridge_' . $name );
	}

	/**
	 * Registers the selected provider's authenticated inbound notification route.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_routes(): void {
		register_rest_route(
			'vaultweave/v1',
			'/remote/(?P<provider>drive|dropbox|onedrive|github)',
			array(
				'methods'             => array( 'GET', 'POST' ),
				'permission_callback' => '__return_true',
				'callback'            => array( self::class, 'vwv_webhook_action' ),
			)
		);
	}

	/**
	 * Verifies native provider authentication before admitting a notification job.
	 *
	 * @since 1.0.0
	 * @param WP_REST_Request $request Actual native REST request.
	 * @return WP_REST_Response|WP_Error Receipt only, never file access.
	 */
	public static function vwv_webhook_action( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$provider = (string) $request->get_param( 'provider' );
		$query    = $request->get_query_params();
		if ( ( 'onedrive' === $provider && array_key_exists( 'validationToken', $query ) ) || ( 'dropbox' === $provider && 'GET' === $request->get_method() ) ) {
			return self::vwv_verification( $provider, $request );
		}
		if ( 'POST' !== $request->get_method() ) {
			return self::vwv_error( 'webhook_method' );
		}
		$headers = array();
		foreach ( $request->get_headers() as $name => $values ) {
			if ( is_array( $values ) && 1 === count( $values ) && is_string( $values[0] ) ) {
				$headers[ str_replace( '_', '-', strtolower( $name ) ) ] = $values[0];
			}
		}
		$result = self::vwv_webhook( (string) $request->get_param( 'provider' ), $request->get_body(), $headers );
		return is_wp_error( $result ) ? $result : new WP_REST_Response( $result, 202 );
	}

	/**
	 * Durably queues a genuine authenticated hint, with no permission from its body.
	 *
	 * A facade-admitted notification without a saved runtime receipt is an explicit
	 * reconciliation case. An error or retry never pretends that local sync finished.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected webhook-capable connection.
	 * @param string $body Exact raw native request body.
	 * @param array  $headers Lowercase native headers.
	 * @return array|WP_Error Durable accepted job or authentic failure.
	 */
	public static function vwv_webhook( string $provider, string $body, array $headers ): array|WP_Error {
		if ( ! in_array( $provider, array( 'drive', 'dropbox', 'onedrive', 'github' ), true ) || 1048576 < strlen( $body ) ) {
			return self::vwv_error( 'webhook_input' );
		}
		$names = array( 'x-github-event', 'x-github-delivery', 'x-hub-signature-256', 'x-dropbox-signature', 'x-goog-channel-id', 'x-goog-channel-token', 'x-goog-message-number', 'x-goog-resource-id', 'x-goog-resource-state' );
		$proof = array_intersect_key( $headers, array_flip( $names ) );
		ksort( $proof );
		$id       = hash( 'sha256', $provider . ':' . $body . ':' . wp_json_encode( $proof ) );
		$existing = self::vwv_operation( $id );
		if ( ! is_wp_error( $existing ) ) {
			$current = self::vwv_connection( $provider );
			if ( is_wp_error( $current ) || $current['binding'] !== $existing['binding'] || ( 0 === $existing['job'] && 'complete' !== $existing['status'] ) ) {
				return self::vwv_error( 'webhook_reconciliation' );
			}
			return array(
				'receipt'      => $id,
				'accepted'     => true,
				'replayed'     => true,
				'synchronized' => 'complete' === $existing['status'],
			);
		}
		$accepted = VWV_Remote::vwv_webhook( $provider, $body, $headers );
		if ( is_wp_error( $accepted ) ) {
			return $accepted;
		}
		$op        = array(
			'id'           => $id,
			'revision'     => 1,
			'actor'        => 0,
			'provider'     => $provider,
			'binding'      => $accepted['binding'],
			'command'      => 'changes',
			'source'       => array(),
			'name'         => '',
			'target'       => array(),
			'step'         => 0,
			'phase'        => 'start',
			'status'       => 'queued',
			'job'          => 0,
			'effect'       => '',
			'progress'     => array(),
			'created'      => time(),
			'notification' => $accepted['receipt'],
		);
		$authority = self::vwv_bridge( 'authorize', array( $op, array( 'notification' => $accepted ) ) );
		$actor     = is_wp_error( $authority ) ? 0 : ( $authority['actor'] ?? 0 );
		if ( is_wp_error( $authority ) || true !== ( $authority['allowed'] ?? null ) || ! is_int( $actor ) || ! get_userdata( $actor ) || ! user_can( $actor, 'manage_vwv' ) ) {
			return self::vwv_error( 'webhook_reconciliation' );
		}
		$op['actor'] = $actor;
		$saved       = self::vwv_change(
			static function ( $runtime ) use ( $id, $op ) {
				if ( isset( $runtime['operations'][ $id ] ) || 128 <= count( $runtime['operations'] ) ) {
					return self::vwv_error( 'capacity' );
				}
				$runtime['operations'][ $id ] = $op;
				return $runtime;
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$job = self::vwv_schedule( $op );
		return is_wp_error( $job ) ? $job : array(
			'receipt'      => $id,
			'accepted'     => true,
			'synchronized' => false,
		);
	}

	/**
	 * Reads only safe facade binding fields from the existing admission record.
	 *
	 * @since 1.0.0
	 * @param string $provider Exact approved provider.
	 * @return array|WP_Error Enabled revision, root and nonsecret configuration.
	 */
	private static function vwv_connection( string $provider ): array|WP_Error {
		if ( ! array_key_exists( $provider, VWV_Remote::vwv_providers() ) ) {
			return self::vwv_error( 'provider' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$value = $state['remote']['providers'][ $provider ] ?? null;
		if ( ! is_array( $value ) || ! is_array( $value['config'] ?? null ) || true !== ( $value['config']['enabled'] ?? false ) ) {
			return self::vwv_error( 'disabled' );
		}
		if ( ! is_int( $value['revision'] ?? null ) || 1 > $value['revision'] || ! self::vwv_hex( $value['root'] ?? null, 64 ) || ! is_int( $value['config']['max_bytes'] ?? null ) ) {
			return self::vwv_error( 'configuration' );
		}
		return array(
			'binding' => array(
				'revision' => $value['revision'],
				'root'     => $value['root'],
			),
			'config'  => $value['config'],
		);
	}

	/**
	 * Checks actual manager/session and this runtime's mutation nonce.
	 *
	 * @since 1.0.0
	 * @param string $nonce Actual WordPress nonce.
	 * @return bool Whether the browser actor is currently authorized.
	 */
	private static function vwv_admin( string $nonce ): bool {
		if ( ! current_user_can( 'manage_vwv' ) || 1 > get_current_user_id() || '' === wp_get_session_token() ) {
			return false;
		}
		if ( false === wp_verify_nonce( $nonce, 'vwv_remote_runtime' ) ) {
			return false;
		}
		return true;
	}

	/**
	 * Signs a bounded session-bound selection without exposing provider capabilities.
	 *
	 * @since 1.0.0
	 * @param array $selection Whitelisted public resource identity and binding.
	 * @return string Short-lived signed selection.
	 */
	private static function vwv_selection( array $selection ): string {
		$selection['actor']   = get_current_user_id();
		$selection['session'] = hash( 'sha256', wp_get_session_token() );
		$selection['expires'] = time() + 600;
		$body                 = bin2hex( wp_json_encode( $selection ) );
		return $body . '.' . hash_hmac( 'sha256', $body, wp_salt( 'auth' ) . ':vwv_remote_selection' );
	}

	/**
	 * Opens only an authentic fresh selection issued to the current manager.
	 *
	 * @since 1.0.0
	 * @param string $token Issued signed selection.
	 * @return array|WP_Error Exact current provider/root resource.
	 */
	private static function vwv_open_selection( string $token ): array|WP_Error {
		if ( 8192 < strlen( $token ) || 2 !== count( explode( '.', $token ) ) ) {
			return self::vwv_error( 'selection' );
		}
		list( $body, $signature ) = explode( '.', $token );
		if ( ! self::vwv_hex( $signature, 64 ) || ! hash_equals( hash_hmac( 'sha256', $body, wp_salt( 'auth' ) . ':vwv_remote_selection' ), $signature ) ) {
			return self::vwv_error( 'selection' );
		}
		$decoded = 0 === strlen( $body ) % 2 && ctype_xdigit( $body ) ? hex2bin( $body ) : false;
		$value   = is_string( $decoded ) ? json_decode( $decoded, true, 16 ) : null;
		if ( ! is_array( $value ) || ( $value['actor'] ?? null ) !== get_current_user_id() || ( $value['session'] ?? '' ) !== hash( 'sha256', wp_get_session_token() ) || ! is_int( $value['expires'] ?? null ) || time() >= $value['expires'] || ! is_string( $value['provider'] ?? null ) || ! is_array( $value['binding'] ?? null ) ) {
			return self::vwv_error( 'selection' );
		}
		$current = self::vwv_connection( $value['provider'] );
		return is_wp_error( $current ) || $current['binding'] !== $value['binding'] ? self::vwv_error( 'stale' ) : $value;
	}

	/**
	 * Lists an authorized native provider page and issues exact resource selections.
	 *
	 * @since 1.0.0
	 * @param string $provider Approved connection.
	 * @param string $selector Optional signed folder/page selection.
	 * @param string $nonce Current runtime nonce.
	 * @return array|WP_Error Safe names, selections and actual continuation.
	 */
	public static function vwv_browse( string $provider, string $selector, string $nonce ): array|WP_Error {
		if ( ! self::vwv_admin( $nonce ) ) {
			return self::vwv_error( 'permission' );
		}
		$current = self::vwv_connection( $provider );
		if ( is_wp_error( $current ) || 'cloudfront' === $provider ) {
			return is_wp_error( $current ) ? $current : self::vwv_error( 'operation' );
		}
		$operation = 'list';
		$input     = array();
		if ( '' !== $selector ) {
			$chosen = self::vwv_open_selection( $selector );
			if ( is_wp_error( $chosen ) || $chosen['provider'] !== $provider || ! in_array( $chosen['kind'] ?? '', array( 'folder', 'page' ), true ) ) {
				return self::vwv_error( 'selection' );
			}
			$input     = $chosen['source'];
			$operation = $chosen['operation'];
		} elseif ( 'github' === $provider ) {
			$release = VWV_Remote::vwv_request( $provider, 'release', array(), $current['binding'] );
			if ( is_wp_error( $release ) || ! is_int( $release['data']['item']['id'] ?? null ) ) {
				return is_wp_error( $release ) ? $release : self::vwv_error( 'response' );
			}
			$input     = array( 'release_id' => $release['data']['item']['id'] );
			$operation = 'assets';
		}
		$reply = VWV_Remote::vwv_request( $provider, $operation, $input, $current['binding'] );
		if ( is_wp_error( $reply ) ) {
			return $reply;
		}
		$items = $reply['data']['items'] ?? array();
		if ( ! is_array( $items ) || 1000 < count( $items ) ) {
			return self::vwv_error( 'response' );
		}
		$result = array(
			'provider'       => $provider,
			'items'          => array(),
			'next'           => '',
			'retained_local' => true,
		);
		foreach ( $items as $item ) {
			$selected = self::vwv_item( $provider, $item, $current['binding'] );
			if ( is_wp_error( $selected ) ) {
				return $selected;
			}
			$result['items'][] = array(
				'name'      => $selected['name'],
				'kind'      => $selected['kind'],
				'selection' => self::vwv_selection( $selected ),
			);
		}
		if ( isset( $reply['handle'] ) && self::vwv_hex( $reply['handle'], 64 ) ) {
			$result['next'] = self::vwv_selection(
				array(
					'provider'  => $provider,
					'binding'   => $current['binding'],
					'kind'      => 'page',
					'operation' => $operation,
					'source'    => array( 'handle' => $reply['handle'] ),
				)
			);
		}
		return $result;
	}

	/**
	 * Reduces provider results to exact approved resource fields, never download URLs.
	 *
	 * @since 1.0.0
	 * @param string $provider Selected provider.
	 * @param array  $item Actual adapter item.
	 * @param array  $binding Current facade binding.
	 * @return array|WP_Error Signed-selection payload.
	 */
	private static function vwv_item( string $provider, array $item, array $binding ): array|WP_Error {
		$folder = true === ( $item['folder'] ?? false ) || 'folder' === ( $item['type'] ?? '' ) || 'folder' === ( $item['.tag'] ?? '' ) || 'application/vnd.google-apps.folder' === ( $item['mimeType'] ?? '' ) || is_array( $item['folder'] ?? null );
		$source = array();
		if ( in_array( $provider, array( 's3', 'r2', 'wasabi', 'digitalocean' ), true ) ) {
			$source = array( $folder ? 'prefix' : 'key' => $item['key'] ?? $item['prefix'] ?? '' );
		} elseif ( 'github' === $provider ) {
			$source = array( 'asset_id' => $item['id'] ?? 0 );
		} elseif ( 'dropbox' === $provider ) {
			$source = array( 'path' => $item['path_display'] ?? $item['path_lower'] ?? $item['path'] ?? '' );
		} else {
			$source = array( 'id' => $item['id'] ?? '' );
		}
		foreach ( $source as $value ) {
			if ( ( ! is_string( $value ) && ! is_int( $value ) ) || '' === $value || 0 === $value || 2048 < strlen( (string) $value ) || preg_match( '/[\x00-\x1f\x7f]/', (string) $value ) ) {
				return self::vwv_error( 'response' );
			}
		}
		$name = $item['name'] ?? wp_basename( (string) reset( $source ) );
		if ( ! is_string( $name ) || '' === $name || 512 < strlen( $name ) ) {
			return self::vwv_error( 'response' );
		}
		return array(
			'provider'  => $provider,
			'binding'   => $binding,
			'source'    => $source,
			'name'      => sanitize_file_name( $name ),
			'kind'      => $folder ? 'folder' : 'file',
			'operation' => 'list',
		);
	}

	/**
	 * Reserves an immutable operation before creating its real canonical job.
	 *
	 * @since 1.0.0
	 * @param string $command Import, mirror, watch, changes or invalidate.
	 * @param string $selection Authentic selected remote resource.
	 * @param array  $target Server-revalidated native target choices.
	 * @param string $nonce Actual manager nonce.
	 * @return array|WP_Error Safe durable operation receipt.
	 */
	public static function vwv_queue( string $command, string $selection, array $target, string $nonce ): array|WP_Error {
		if ( ! self::vwv_admin( $nonce ) || ! in_array( $command, array( 'import', 'mirror', 'watch', 'watch_renew', 'watch_stop', 'changes', 'invalidate', 'remote_delete' ), true ) ) {
			return self::vwv_error( 'permission' );
		}
		$chosen = self::vwv_open_selection( $selection );
		if ( is_wp_error( $chosen ) || ( 'import' === $command && 'file' !== ( $chosen['kind'] ?? '' ) ) || 4096 < strlen( (string) wp_json_encode( $target ) ) ) {
			return self::vwv_error( 'selection' );
		}
		$cloud = in_array( $chosen['provider'], array( 'drive', 'dropbox', 'onedrive' ), true ) && in_array( $command, array( 'mirror', 'remote_delete' ), true );
		if ( $cloud && ( array_diff( array_keys( $target ), array( 'file', 'version', 'member', 'intent' ) ) || ! is_int( $target['file'] ?? null ) || 1 > $target['file'] || ( 'mirror' === $command && ! in_array( $target['intent'] ?? null, array( 'create', 'replace' ), true ) ) || ( 'remote_delete' === $command && 'file' !== $chosen['kind'] ) || ( 'mirror' === $command && ( ( 'create' === ( $target['intent'] ?? null ) && ! in_array( $chosen['kind'], array( 'folder', 'connection' ), true ) ) || ( 'replace' === ( $target['intent'] ?? null ) && 'file' !== $chosen['kind'] ) ) ) || ( isset( $target['version'] ) && ! self::vwv_hex( $target['version'], 24 ) ) || ( isset( $target['member'] ) && ! self::vwv_hex( $target['member'], 24 ) ) ) ) {
			return self::vwv_error( 'target' );
		}
		$storage = 'mirror' === $command && in_array( $chosen['provider'], array( 's3', 'r2', 'wasabi', 'digitalocean' ), true );
		if ( $storage && ( array_diff( array_keys( $target ), array( 'file', 'version', 'member', 'intent' ) ) || ! is_int( $target['file'] ?? null ) || 1 > $target['file'] || ( isset( $target['intent'] ) && 'create' !== $target['intent'] ) || ( isset( $target['version'] ) && ! self::vwv_hex( $target['version'], 24 ) ) || ( isset( $target['member'] ) && ! self::vwv_hex( $target['member'], 24 ) ) ) ) {
			return self::vwv_error( 'target' );
		}
		$invalidate = 'invalidate' === $command;
		if ( $invalidate && ( 'cloudfront' !== $chosen['provider'] || array_diff( array_keys( $target ), array( 'file', 'version', 'member' ) ) || ! is_int( $target['file'] ?? null ) || 1 > $target['file'] || ( isset( $target['version'] ) && ! self::vwv_hex( $target['version'], 24 ) ) || ( isset( $target['member'] ) && ! self::vwv_hex( $target['member'], 24 ) ) ) ) {
			return self::vwv_error( 'target' );
		}
		$receipt   = bin2hex( random_bytes( 32 ) );
		$op        = array(
			'id'       => $receipt,
			'revision' => 1,
			'actor'    => get_current_user_id(),
			'provider' => $chosen['provider'],
			'binding'  => $chosen['binding'],
			'command'  => $command,
			'source'   => $chosen['source'],
			'name'     => $chosen['name'] ?? '',
			'target'   => $target,
			'step'     => 0,
			'phase'    => 'start',
			'status'   => 'queued',
			'job'      => 0,
			'effect'   => '',
			'progress' => array(),
			'created'  => time(),
		);
		$authority = self::vwv_bridge(
			'authorize',
			array(
				$op,
				array(
					'actor' => get_current_user_id(),
					'job'   => null,
				),
			)
		);
		if ( is_wp_error( $authority ) || true !== ( $authority['allowed'] ?? null ) ) {
			return is_wp_error( $authority ) ? $authority : self::vwv_error( 'authority' );
		}
		if ( ! empty( $target['file'] ) ) {
			$record = is_int( $target['file'] ) ? VWV_Store::vwv_record( $target['file'] ) : self::vwv_error( 'target' );
			if ( is_wp_error( $record ) || 'protected' !== ( $record['status'] ?? '' ) || ! self::vwv_hex( $record['current'] ?? null, 24 ) ) {
				return self::vwv_error( 'target' );
			}
			$op['target'] = array(
				'file'                     => $target['file'],
				'expected_current'         => $record['current'],
				'expected_manifest_sha256' => hash( 'sha256', wp_json_encode( $record ) ),
			);
			if ( $cloud || $storage || $invalidate ) {
				$identity = VWV_File_Runtime::vwv_identity( $target['file'], $target['version'] ?? '', $target['member'] ?? '' );
				if ( is_wp_error( $identity ) ) {
					return $identity;
				}
				$op['target']['version'] = $identity['version'];
				$op['target']['member']  = $identity['id'];
				if ( $invalidate ) {
					$op['target']['origin_binding'] = $authority['origin_binding'];
					$op['target']['object_sha256']  = $authority['object_sha256'];
					$op['target']['paths']          = $authority['paths'];
				} else {
					$op['target']['intent'] = 'remote_delete' === $command ? 'delete' : ( $target['intent'] ?? 'create' );
				}
			}
		}
		$saved = self::vwv_change(
			static function ( $runtime ) use ( $receipt, $op ) {
				if ( 128 <= count( $runtime['operations'] ) || isset( $runtime['operations'][ $receipt ] ) ) {
					return self::vwv_error( 'capacity' );
				}
				$runtime['operations'][ $receipt ] = $op;
				return $runtime;
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$job = self::vwv_schedule( $op );
		return is_wp_error( $job ) ? $job : self::vwv_status( $receipt );
	}

	/**
	 * Creates or reconciles only the exact existing deterministic child job.
	 *
	 * @since 1.0.0
	 * @param array $op Actual stored operation.
	 * @return int|WP_Error Canonical job identifier.
	 */
	private static function vwv_schedule( array $op ): int|WP_Error {
		$payload = array(
			'receipt' => $op['id'],
			'step'    => $op['step'],
		);
		$due     = 0;
		if ( 'invalidate' === $op['command'] && 'invalidation_status' === $op['phase'] ) {
			$due = $op['progress']['poll_after'] ?? null;
			if ( ! is_int( $due ) || 1 > $due || time() + 3600 < $due ) {
				return self::vwv_error( 'invalidation_due' );
			}
			$due = $due <= time() ? 0 : $due;
		}
		$id = VWV_Store::vwv_job( 'vwv_remote', $payload, 'remote:' . $op['id'] . ':' . $op['step'], $due );
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		$next        = $op;
		$next['job'] = $id;
		$saved       = self::vwv_replace( $op, $next );
		return is_wp_error( $saved ) ? $saved : $id;
	}

	/**
	 * Returns only the current manager's safe immutable receipt and progress.
	 *
	 * @since 1.0.0
	 * @param string $receipt Actual operation identifier.
	 * @return array|WP_Error Safe status without paths, credentials or handles.
	 */
	public static function vwv_status( string $receipt ): array|WP_Error {
		if ( ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error( 'permission' );
		}
		$op = self::vwv_operation( $receipt );
		return is_wp_error( $op ) ? $op : array(
			'receipt'                           => $receipt,
			'revision'                          => $op['revision'],
			'provider'                          => $op['provider'],
			'command'                           => $op['command'],
			'status'                            => $op['status'],
			'phase'                             => $op['phase'],
			'job'                               => $op['job'],
			'offset'                            => $op['progress']['offset'] ?? 0,
			'size'                              => $op['progress']['size'] ?? 0,
			'reason'                            => $op['reason'] ?? '',
			'file'                              => $op['file'] ?? 0,
			'retained_local'                    => true,
			'retirements'                       => count( $op['progress']['retirements'] ?? array() ),
			'transport_acknowledged'            => isset( $op['progress']['transport_receipt'] ) || isset( $op['result']['transport_receipt'] ),
			'invalidation_id'                   => $op['progress']['invalidation_id'] ?? '',
			'invalidation_status'               => $op['result']['invalidation_status'] ?? '',
			'path_count'                        => $op['progress']['path_count'] ?? count( $op['target']['paths'] ?? array() ),
			'revokes_signed_urls'               => false,
			'baseline_requires_existing_import' => ! empty( $op['baseline_requires_existing_import'] ),
		);
	}

	/**
	 * Reads an exact bounded operation without accepting another runtime schema.
	 *
	 * @since 1.0.0
	 * @param string $receipt Immutable identity.
	 * @return array|WP_Error Stored operation.
	 */
	private static function vwv_operation( string $receipt ): array|WP_Error {
		$runtime = self::vwv_state();
		$op      = is_wp_error( $runtime ) ? null : ( $runtime['operations'][ $receipt ] ?? null );
		return self::vwv_hex( $receipt, 64 ) && is_array( $op ) && ( $op['id'] ?? null ) === $receipt && is_int( $op['revision'] ?? null ) && is_int( $op['step'] ?? null ) && is_array( $op['progress'] ?? null ) ? $op : self::vwv_error( 'receipt' );
	}

	/**
	 * Rechecks current actor, connection and exact immutable job in preparation.
	 *
	 * @since 1.0.0
	 * @param array $payload Canonical immutable job input.
	 * @param int   $id Actual canonical job ID.
	 * @return array|WP_Error Prepared stored operation, without effects.
	 */
	public static function vwv_prepare( array $payload, int $id ): array|WP_Error {
		$op               = self::vwv_operation( is_string( $payload['receipt'] ?? null ) ? $payload['receipt'] : '' );
		$expected_payload = is_wp_error( $op ) ? array() : array(
			'receipt' => $op['id'],
			'step'    => $op['step'],
		);
		if ( is_wp_error( $op ) || $payload !== $expected_payload || $op['job'] !== $id || '' !== $op['effect'] || in_array( $op['status'], array( 'complete', 'uncertain' ), true ) ) {
			return self::vwv_error( 'job' );
		}
		$current = self::vwv_connection( $op['provider'] );
		$job     = VWV_Jobs::vwv_status( $id, 'vwv_remote', $payload );
		if ( is_wp_error( $current ) || $current['binding'] !== $op['binding'] || ! get_userdata( $op['actor'] ) || ! user_can( $op['actor'], 'manage_vwv' ) || ( 0 !== get_current_user_id() && get_current_user_id() !== $op['actor'] ) || is_wp_error( $job ) || 'running' !== $job['status'] ) {
			return self::vwv_error( 'stale' );
		}
		return $op;
	}

	/**
	 * Executes one bounded effect under both the genuine Jobs claim and own lease.
	 *
	 * @since 1.0.0
	 * @param array $prepared Exact prepared operation snapshot.
	 * @param array $payload Actual immutable job input.
	 * @param int   $id Actual claimed job ID.
	 * @return true|WP_Error Outcome of this single child step.
	 */
	public static function vwv_execute( array $prepared, array $payload, int $id ): true|WP_Error {
		if ( self::$vwv_worker || ! is_callable( array( VWV_Jobs::class, 'vwv_is_executing_identity' ) ) || ! VWV_Jobs::vwv_is_executing_identity( 'vwv_remote', $id, $payload ) ) {
			return self::vwv_error( 'claim' );
		}
		$current = self::vwv_prepare( $payload, $id );
		if ( is_wp_error( $current ) || $current !== $prepared ) {
			return self::vwv_error( 'stale' );
		}
		$op           = $prepared;
		$op['effect'] = bin2hex( random_bytes( 16 ) );
		$op['status'] = 'running';
		$claimed      = self::vwv_replace( $prepared, $op );
		if ( is_wp_error( $claimed ) ) {
			return $claimed;
		}
		$op               = $claimed;
		self::$vwv_worker = array(
			'type'    => 'vwv_remote',
			'id'      => $id,
			'payload' => $payload,
			'receipt' => $op['id'],
			'effect'  => $op['effect'],
		);
		try {
			$authority = self::vwv_bridge( 'authorize', array( $op, self::$vwv_worker ) );
			$result    = is_wp_error( $authority ) || true !== ( $authority['allowed'] ?? null ) ? self::vwv_error( 'authority' ) : self::vwv_step( $op, $authority );
			if ( is_wp_error( $result ) || ! self::vwv_live( $op ) ) {
				$uncertain           = $op;
				$uncertain['status'] = 'uncertain';
				$uncertain['reason'] = is_wp_error( $result ) ? $result->get_error_code() : 'claim_expired';
				self::vwv_replace( $op, $uncertain );
				return is_wp_error( $result ) ? $result : self::vwv_error( 'claim_expired' );
			}
			$result['effect'] = '';
			++$result['step'];
			$result['job'] = 0;
			$saved         = self::vwv_replace( $op, $result );
			if ( is_wp_error( $saved ) ) {
				return $saved;
			}
			if ( 'complete' !== $saved['status'] ) {
				$scheduled = self::vwv_schedule( $saved );
				if ( is_wp_error( $scheduled ) ) {
					return $scheduled;
				}
			}
			return true;
		} catch ( Throwable $exception ) {
			$uncertain           = $op;
			$uncertain['status'] = 'uncertain';
			$uncertain['reason'] = 'execution_interrupted';
			self::vwv_replace( $op, $uncertain );
			return self::vwv_error( 'execution_interrupted' );
		} finally {
			self::$vwv_worker = array();
		}
	}

	/**
	 * Checks the request-local worker, exact persistent effect and current binding.
	 *
	 * @since 1.0.0
	 * @param array $op Expected active operation.
	 * @return bool Whether this worker can still perform or accept an effect.
	 */
	private static function vwv_live( array $op ): bool {
		if ( ! self::$vwv_worker || self::$vwv_worker['receipt'] !== $op['id'] || self::$vwv_worker['effect'] !== $op['effect'] || ! is_callable( array( VWV_Jobs::class, 'vwv_is_executing_identity' ) ) || ! VWV_Jobs::vwv_is_executing_identity( 'vwv_remote', self::$vwv_worker['id'], self::$vwv_worker['payload'] ) ) {
			return false;
		}
		$current    = self::vwv_operation( $op['id'] );
		$connection = self::vwv_connection( $op['provider'] );
		return ! is_wp_error( $current ) && $current === $op && ! is_wp_error( $connection ) && $connection['binding'] === $op['binding'] && user_can( $op['actor'], 'manage_vwv' );
	}

	/**
	 * Dispatches only selected real transport operations with local preservation.
	 *
	 * @since 1.0.0
	 * @param array $op Actual active operation.
	 * @param array $authority Actual current native authorization.
	 * @return array|WP_Error Next operation snapshot.
	 */
	private static function vwv_step( array $op, array $authority ): array|WP_Error {
		if ( ! self::vwv_live( $op ) ) {
			return self::vwv_error( 'claim' );
		}
		if ( 'import' === $op['command'] ) {
			return self::vwv_import_step( $op, $authority );
		}
		if ( 'mirror' === $op['command'] ) {
			if ( in_array( $op['provider'], array( 'drive', 'dropbox', 'onedrive' ), true ) ) {
				return self::vwv_upload_step( $op, $authority );
			}
			return self::vwv_with_reader(
				$op,
				array(
					'file'    => $op['target']['file'],
					'version' => $op['target']['version'],
					'member'  => $op['target']['member'],
				),
				static function ( array $reader ) use ( $op, $authority ): array|WP_Error {
					return self::vwv_mirror_bytes( $op, $authority, $reader );
				}
			);
		}
		if ( 'remote_delete' === $op['command'] ) {
			return self::vwv_remote_delete_step( $op, $authority );
		}
		if ( in_array( $op['command'], array( 'watch', 'watch_renew', 'watch_stop' ), true ) ) {
			return self::vwv_watch_step( $op );
		}
		if ( 'changes' === $op['command'] ) {
			return self::vwv_changes_step( $op, $authority );
		}
		if ( 'invalidate' === $op['command'] ) {
			return self::vwv_invalidate_step( $op, $authority );
		}
		$input = is_array( $authority['input'] ?? null ) ? $authority['input'] : array();
		$reply = VWV_Remote::vwv_request( $op['provider'], $op['command'], $input, $op['binding'] );
		if ( is_wp_error( $reply ) ) {
			return $reply;
		}
		$op['status'] = 'complete';
		$op['phase']  = 'accepted';
		$op['result'] = array(
			'receipt'        => hash( 'sha256', (string) wp_json_encode( $reply ) ),
			'retained_local' => true,
		);
		return $op;
	}

	/**
	 * Pulls authoritative changes and waits for actual immutable local import receipts.
	 *
	 * A Drive baseline token starts future monitoring; existing files must first be
	 * imported through the actual scoped browser. Deleted remote items never erase
	 * native bytes here: an enabled deletion policy requires a reviewed native target.
	 *
	 * @since 1.0.0
	 * @param array $op Genuine active changes operation.
	 * @param array $authority Fresh native known-ID and source mappings.
	 * @return array|WP_Error Next page/child/checkpoint phase.
	 */
	private static function vwv_changes_step( array $op, array $authority ): array|WP_Error {
		if ( ! in_array( $op['provider'], array( 'drive', 'dropbox', 'onedrive', 'github' ), true ) ) {
			return self::vwv_error( 'sync_provider' );
		}
		if ( 'wait_children' === $op['phase'] ) {
			foreach ( $op['progress']['children'] as $receipt ) {
				$child = self::vwv_operation( $receipt );
				if ( is_wp_error( $child ) || in_array( $child['status'], array( 'uncertain', 'cancelled' ), true ) ) {
					return self::vwv_error( 'sync_child_review' );
				}
				if ( 'complete' !== $child['status'] ) {
					return $op;
				}
			}
			if ( ! empty( $op['progress']['more'] ) ) {
				$op['phase'] = 'page';
				return $op;
			}
			if ( 'github' !== $op['provider'] && ! empty( $op['progress']['cursor'] ) ) {
				$accepted = VWV_Remote::vwv_sync_receipt( $op['provider'], $op['progress']['previous'], $op['progress']['cursor'], $op['binding'] );
				if ( is_wp_error( $accepted ) ) {
					return $accepted;
				}
				$op['checkpoint'] = $op['progress']['cursor'];
			}
			$op['status'] = 'complete';
			$op['phase']  = 'synchronized';
			return $op;
		}
		$claimed              = $op;
		$runtime              = self::vwv_state();
		$scope                = hash( 'sha256', $op['provider'] . ':' . $op['binding']['root'] );
		$input                = array();
		$binding              = $op['binding'];
		$binding['known_ids'] = is_array( $authority['known_ids'] ?? null ) ? $authority['known_ids'] : array();
		if ( 'start' === $op['phase'] ) {
			$previous       = is_wp_error( $runtime ) ? '' : ( $runtime['checkpoints'][ $scope ] ?? '' );
			$op['progress'] = array(
				'previous' => $previous,
				'cursor'   => $previous,
				'children' => array(),
				'pages'    => 0,
			);
			if ( 'drive' === $op['provider'] && '' === $previous ) {
				$start = VWV_Remote::vwv_request( 'drive', 'changes_start', array(), $binding );
				if ( is_wp_error( $start ) || ! self::vwv_hex( $start['handle'] ?? null, 64 ) ) {
					return is_wp_error( $start ) ? $start : self::vwv_error( 'sync_cursor' );
				}
				$op['progress']['cursor']                = $start['handle'];
				$op['baseline_requires_existing_import'] = true;
				$op['phase']                             = 'page';
				return $op;
			}
		}
		if ( 1000 <= $op['progress']['pages'] ) {
			return self::vwv_error( 'sync_page_limit' );
		}
		if ( 'github' === $op['provider'] ) {
			if ( empty( $op['progress']['release'] ) ) {
				$release = VWV_Remote::vwv_request( 'github', 'release', array(), $binding );
				if ( is_wp_error( $release ) || ! is_int( $release['data']['item']['id'] ?? null ) ) {
					return is_wp_error( $release ) ? $release : self::vwv_error( 'release' );
				}
				$op['progress']['release'] = $release['data']['item']['id'];
				$op['phase']               = 'page';
				return $op;
			}
			$input = array( 'release_id' => $op['progress']['release'] );
		}
		if ( '' !== $op['progress']['cursor'] ) {
			$input = array( 'handle' => $op['progress']['cursor'] );
		}
		$reply = VWV_Remote::vwv_request( $op['provider'], 'github' === $op['provider'] ? 'assets' : 'changes', $input, $binding );
		if ( is_wp_error( $reply ) ) {
			return $reply;
		}
		$items = $reply['data']['items'] ?? array();
		if ( ! is_array( $items ) || 1000 < count( $items ) ) {
			return self::vwv_error( 'sync_items' );
		}
		$children = array();
		foreach ( $items as $item ) {
			if ( true === ( $item['scope_lost'] ?? false ) ) {
				return self::vwv_error( 'sync_scope_lost_review' );
			}
			$removed = true === ( $item['removed'] ?? false ) || isset( $item['deleted'] ) || 'deleted' === ( $item['.tag'] ?? '' );
			if ( $removed ) {
				$current = self::vwv_connection( $op['provider'] );
				if ( is_wp_error( $current ) ) {
					return $current;
				}
				if ( true === $current['config']['allow_delete'] ) {
					$retired = self::vwv_retire_step( $claimed, $item );
					if ( is_wp_error( $retired ) ) {
						return $retired;
					}
					$op['progress']['retirements'][] = $retired;
					continue;
				}
				$op['progress']['removed_requires_review'] = true;
				continue;
			}
			$native   = is_array( $item['item'] ?? null ) ? $item['item'] : ( is_array( $item['file'] ?? null ) ? $item['file'] : $item );
			$selected = self::vwv_item( $op['provider'], $native, $op['binding'] );
			if ( is_wp_error( $selected ) ) {
				return $selected;
			}
			if ( 'folder' === $selected['kind'] ) {
				continue;
			}
			$key     = hash( 'sha256', $op['provider'] . ':' . $op['binding']['root'] . ':' . wp_json_encode( $selected['source'] ) );
			$mapping = is_wp_error( $runtime ) ? null : ( $runtime['mappings'][ $key ] ?? null );
			$child   = self::vwv_child( $op, $selected, is_array( $mapping ) ? array( 'file' => $mapping['file'] ) : array(), hash( 'sha256', wp_json_encode( $native ) ) );
			if ( is_wp_error( $child ) ) {
				return $child;
			}
			$children[] = $child;
		}
		$op['progress']['children'] = $children;
		$op['progress']['cursor']   = $reply['handle'] ?? '';
		$op['progress']['more']     = true === ( $reply['data']['has_more'] ?? false ) || true === ( $reply['data']['more'] ?? false ) || ( 'github' === $op['provider'] && isset( $reply['handle'] ) );
		++$op['progress']['pages'];
		$op['phase'] = 'wait_children';
		return $op;
	}

	/**
	 * Reserves a deterministic import child only from the actual authoritative page.
	 *
	 * @since 1.0.0
	 * @param array  $ancestor Actual executing remote sync parent.
	 * @param array  $selection Whitelisted actual provider item.
	 * @param array  $target Current native mapping, independently authorized again.
	 * @param string $generation Actual page item fingerprint.
	 * @return string|WP_Error Durable child receipt.
	 */
	private static function vwv_child( array $ancestor, array $selection, array $target, string $generation ): string|WP_Error {
		if ( ! self::vwv_live( $ancestor ) ) {
			return self::vwv_error( 'claim' );
		}
		$id       = hash( 'sha256', $ancestor['id'] . ':' . wp_json_encode( $selection['source'] ) . ':' . $generation );
		$existing = self::vwv_operation( $id );
		if ( ! is_wp_error( $existing ) ) {
			if ( $existing['provider'] !== $ancestor['provider'] || $existing['binding'] !== $ancestor['binding'] || $existing['actor'] !== $ancestor['actor'] || ( $existing['parent'] ?? '' ) !== $ancestor['id'] ) {
				return self::vwv_error( 'sync_child' );
			}
			if ( 0 === $existing['job'] && '' === $existing['effect'] && 'queued' === $existing['status'] ) {
				$scheduled = self::vwv_schedule( $existing );
				if ( is_wp_error( $scheduled ) ) {
					return $scheduled;
				}
			}
			return $id;
		}
		$child     = array(
			'id'       => $id,
			'revision' => 1,
			'actor'    => $ancestor['actor'],
			'provider' => $ancestor['provider'],
			'binding'  => $ancestor['binding'],
			'command'  => 'import',
			'source'   => $selection['source'],
			'name'     => $selection['name'],
			'target'   => $target,
			'step'     => 0,
			'phase'    => 'start',
			'status'   => 'queued',
			'job'      => 0,
			'effect'   => '',
			'progress' => array(),
			'created'  => time(),
			'parent'   => $ancestor['id'],
		);
		$authority = self::vwv_bridge( 'authorize', array( $child, self::$vwv_worker ) );
		if ( is_wp_error( $authority ) || true !== ( $authority['allowed'] ?? null ) ) {
			return self::vwv_error( 'sync_target' );
		}
		if ( ! empty( $target['file'] ) ) {
			$record = VWV_Store::vwv_record( $target['file'] );
			if ( is_wp_error( $record ) ) {
				return $record;
			}
			$child['target'] = array(
				'file'                     => $target['file'],
				'expected_current'         => $record['current'],
				'expected_manifest_sha256' => hash( 'sha256', wp_json_encode( $record ) ),
			);
		}
		$saved = self::vwv_change(
			static function ( $runtime ) use ( $id, $child ) {
				if ( isset( $runtime['operations'][ $id ] ) ) {
					return self::vwv_error( 'conflict' );
				}
				if ( 128 <= count( $runtime['operations'] ) ) {
					return self::vwv_error( 'capacity' );
				}
				$runtime['operations'][ $id ] = $child;
				return $runtime;
			}
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$scheduled = self::vwv_schedule( $child );
		return is_wp_error( $scheduled ) ? $scheduled : $id;
	}

	/**
	 * Resolves a currently certified private workspace without trusting a path input.
	 *
	 * @since 1.0.0
	 * @param array $op Exact claimed operation.
	 * @return array|WP_Error Current denied operation directory and certificate facts.
	 */
	private static function vwv_workspace( array $op ): array|WP_Error {
		$value = self::vwv_bridge( 'workspace', array( $op, self::$vwv_worker ) );
		if ( is_wp_error( $value ) || true !== ( $value['denied'] ?? null ) || ! is_int( $value['configuration'] ?? null ) || 0 > $value['configuration'] || ! self::vwv_hex( $value['revision'] ?? null, 32 ) || ! self::vwv_hex( $value['receipt'] ?? null, 64 ) || ! is_string( $value['root'] ?? null ) || ! is_dir( $value['root'] ) || is_link( $value['root'] ) ) {
			return self::vwv_error( 'private_workspace' );
		}
		$root = realpath( $value['root'] );
		if ( false === $root || dirname( $root ) === $root || ( isset( $op['progress']['workspace'] ) && ( $op['progress']['workspace'] !== $value['receipt'] || $op['progress']['workspace_revision'] !== $value['revision'] || $op['progress']['workspace_configuration'] !== $value['configuration'] || hash( 'sha256', wp_normalize_path( $root ) ) !== $op['progress']['root_digest'] ) ) ) {
			return self::vwv_error( 'private_workspace' );
		}
		$directory = wp_normalize_path( $root ) . '/vwv-remote-' . $op['id'];
		if ( is_link( $directory ) || ( ! is_dir( $directory ) && ! wp_mkdir_p( $directory ) ) || realpath( $directory ) !== realpath( $root ) . DIRECTORY_SEPARATOR . 'vwv-remote-' . $op['id'] ) {
			return self::vwv_error( 'private_workspace' );
		}
		$value['root'] = wp_normalize_path( $directory );
		return $value;
	}

	/**
	 * Transfers one verified range per claimed child before native Imports publication.
	 *
	 * @since 1.0.0
	 * @param array $op Actual active operation.
	 * @param array $authority Current native ownership and initial policy.
	 * @return array|WP_Error Next bounded phase.
	 */
	private static function vwv_import_step( array $op, array $authority ): array|WP_Error {
		$workspace = self::vwv_workspace( $op );
		if ( is_wp_error( $workspace ) ) {
			return $workspace;
		}
		if ( 'start' === $op['phase'] ) {
			$transfer = VWV_Remote::vwv_begin_transfer( $op['provider'], $op['source'], $op['binding'] );
			if ( is_wp_error( $transfer ) || ! is_int( $transfer['size'] ?? null ) || 67108864 < $transfer['size'] || 64 < (int) ceil( $transfer['size'] / max( 1, $transfer['chunk_bytes'] ?? 1 ) ) ) {
				return is_wp_error( $transfer ) ? $transfer : self::vwv_error( 'native_member_limit' );
			}
			$op['progress'] = array(
				'workspace'               => $workspace['receipt'],
				'workspace_revision'      => $workspace['revision'],
				'workspace_configuration' => $workspace['configuration'],
				'root_digest'             => hash( 'sha256', wp_normalize_path( dirname( $workspace['root'] ) ) ),
				'handle'                  => $transfer['handle'],
				'size'                    => $transfer['size'],
				'chunk_bytes'             => $transfer['chunk_bytes'],
				'offset'                  => 0,
				'chunks'                  => array(),
			);
			$op['phase']    = 0 === $transfer['size'] ? 'assemble' : 'read';
			return $op;
		}
		if ( 'read' === $op['phase'] ) {
			$progress = $op['progress'];
			$length   = min( $progress['chunk_bytes'], $progress['size'] - $progress['offset'] );
			$reply    = VWV_Remote::vwv_read_range( $op['provider'], $progress['handle'], $progress['offset'], $length, $op['binding'] );
			if ( is_wp_error( $reply ) || ! self::vwv_live( $op ) || ! is_string( $reply['body'] ?? null ) || strlen( $reply['body'] ) !== $length || ! hash_equals( $reply['sha256'], hash( 'sha256', $reply['body'] ) ) ) {
				return is_wp_error( $reply ) ? $reply : self::vwv_error( 'range' );
			}
			$name    = 'chunk-' . $progress['offset'] . '-' . $reply['sha256'] . '.bin';
			$written = self::vwv_write( $workspace['root'] . '/' . $name, $reply['body'] );
			if ( is_wp_error( $written ) ) {
				return $written;
			}
			$op['progress']['chunks'][] = array(
				'name'   => $name,
				'offset' => $progress['offset'],
				'size'   => $length,
				'sha256' => $reply['sha256'],
			);
			$op['progress']['offset']   = $reply['next_offset'];
			$op['phase']                = $reply['complete'] ? 'assemble' : 'read';
			return $op;
		}
		if ( 'assemble' === $op['phase'] ) {
			$assembled = self::vwv_assemble( $op, $workspace['root'] );
			if ( is_wp_error( $assembled ) ) {
				return $assembled;
			}
			$op['progress']['sha256'] = $assembled['sha256'];
			$op['phase']              = 'commit';
			return $op;
		}
		if ( 'commit' === $op['phase'] ) {
			$accepted = VWV_Remote::vwv_commit_receipt(
				$op['provider'],
				$op['progress']['handle'],
				array(
					'size'   => $op['progress']['size'],
					'sha256' => $op['progress']['sha256'],
				),
				$op['binding']
			);
			if ( is_wp_error( $accepted ) ) {
				return $accepted;
			}
			$op['progress']['remote_receipt'] = $accepted['receipt'];
			$op['phase']                      = empty( $op['target']['file'] ) ? 'prepare_import' : 'document';
			return $op;
		}
		if ( 'document' === $op['phase'] ) {
			$document = self::vwv_append_document( $op, $authority, $workspace['root'] );
			if ( is_wp_error( $document ) ) {
				return $document;
			}
			$op['progress']['document'] = $document['document'];
			$op['progress']['target']   = $document['target'];
			$op['phase']                = 'prepare_import';
			return $op;
		}
		if ( 'prepare_import' === $op['phase'] ) {
			$document = $op['progress']['document'] ?? self::vwv_document( $op, $authority, $workspace['root'] );
			if ( is_wp_error( $document ) ) {
				return $document;
			}
			$selector = self::vwv_selector( $op );
			$prepared = VWV_Imports::vwv_prepare( $document, $op['actor'], $selector );
			if ( is_wp_error( $prepared ) || ! is_string( $prepared['id'] ?? null ) ) {
				return is_wp_error( $prepared ) ? $prepared : self::vwv_error( 'import_prepare' );
			}
			$op['progress']['batch'] = $prepared['id'];
			$op['phase']             = 'import';
			return $op;
		}
		if ( 'import' === $op['phase'] ) {
			$accepted = VWV_Imports::vwv_step( $op['progress']['batch'], $op['actor'], 1 );
			if ( is_wp_error( $accepted ) || true !== ( $accepted['terminal'] ?? null ) || 1 !== ( $accepted['complete'] ?? 0 ) || ! is_int( $accepted['rows'][0]['file'] ?? null ) ) {
				return is_wp_error( $accepted ) ? $accepted : self::vwv_error( 'import_review' );
			}
			$op['file']   = $accepted['rows'][0]['file'];
			$op['status'] = 'complete';
			$op['phase']  = 'published';
			return $op;
		}
		return self::vwv_error( 'phase' );
	}

	/**
	 * Exclusively writes a bounded immutable chunk, retaining partials on failure.
	 *
	 * @since 1.0.0
	 * @param string $path Current denied owned destination.
	 * @param string $body Actual bounded verified bytes.
	 * @return true|WP_Error Exclusive publication result.
	 */
	private static function vwv_write( string $path, string $body ): true|WP_Error {
		if ( file_exists( $path ) || is_link( $path ) ) {
			return self::vwv_error( 'existing_output' );
		}
		$stream = new SplFileObject( $path, 'x+b' );
		try {
			$written = 0;
			$total   = strlen( $body );
			while ( $written < $total ) {
				$length = $stream->fwrite( substr( $body, $written, 65536 ) );
				if ( false === $length || 0 === $length ) {
					return self::vwv_error( 'output' );
				}
				$written += $length;
			}
			return $stream->fflush() ? true : self::vwv_error( 'output' );
		} finally {
			$stream = null;
		}
	}

	/**
	 * Streams exact ordered immutable chunks into a new private source.
	 *
	 * @since 1.0.0
	 * @param array  $op Exact current progress.
	 * @param string $root Verified denied operation root.
	 * @return array|WP_Error Actual complete source size and SHA256.
	 */
	private static function vwv_assemble( array $op, string $root ): array|WP_Error {
		$path = $root . '/payload.bin';
		if ( file_exists( $path ) || is_link( $path ) || 64 < count( $op['progress']['chunks'] ) ) {
			return self::vwv_error( 'existing_output' );
		}
		$output = new SplFileObject( $path, 'x+b' );
		$size   = 0;
		$hash   = hash_init( 'sha256' );
		try {
			foreach ( $op['progress']['chunks'] as $chunk ) {
				$source        = $root . '/' . $chunk['name'];
				$expected_name = 'chunk-' . $size . '-' . $chunk['sha256'] . '.bin';
				if ( $chunk['offset'] !== $size || $chunk['name'] !== $expected_name || ! is_file( $source ) || is_link( $source ) || filesize( $source ) !== $chunk['size'] || ! hash_equals( $chunk['sha256'], (string) hash_file( 'sha256', $source ) ) ) {
					return self::vwv_error( 'chunk_integrity' );
				}
				$input = new SplFileObject( $source, 'rb' );
				try {
					$part_hash = hash_init( 'sha256' );
					$copied    = self::vwv_copy( $input, $output, $chunk['size'], $hash, $part_hash );
				} finally {
					$input = null;
				}
				if ( is_wp_error( $copied ) || ! hash_equals( $chunk['sha256'], hash_final( $part_hash ) ) || ! self::vwv_live( $op ) ) {
					return is_wp_error( $copied ) ? $copied : self::vwv_error( 'claim' );
				}
				$size += $chunk['size'];
			}
			if ( $size !== $op['progress']['size'] || ! $output->fflush() ) {
				return self::vwv_error( 'assembly' );
			}
			return array(
				'size'   => $size,
				'sha256' => hash_final( $hash ),
			);
		} finally {
			$output = null;
		}
	}

	/**
	 * Copies a fixed length with bounded memory and verifies exact EOF.
	 *
	 * @since 1.0.0
	 * @param SplFileObject    $input Already-authorized source stream.
	 * @param SplFileObject    $output New owned destination stream.
	 * @param int              $size Exact logical source length.
	 * @param HashContext      $hash Actual accumulated SHA256 context.
	 * @param HashContext|null $part_hash Optional simultaneously verified chunk hash.
	 * @return true|WP_Error Complete exact copy result.
	 */
	private static function vwv_copy( SplFileObject $input, SplFileObject $output, int $size, HashContext $hash, ?HashContext $part_hash = null ): true|WP_Error {
		$read = 0;
		while ( $read < $size ) {
			$body = $input->fread( min( 65536, $size - $read ) );
			if ( false === $body || '' === $body || $output->fwrite( $body ) !== strlen( $body ) ) {
				return self::vwv_error( 'copy' );
			}
			$read += strlen( $body );
			hash_update( $hash, $body );
			if ( null !== $part_hash ) {
				hash_update( $part_hash, $body );
			}
		}
		return '' === $input->fread( 1 ) ? true : self::vwv_error( 'source_changed' );
	}

	/**
	 * Builds a real single-file Imports document from the verified local receipt.
	 *
	 * @since 1.0.0
	 * @param array  $op Exact committed assembly.
	 * @param array  $authority Current native owner and validated policy.
	 * @param string $root Certified denied operation root.
	 * @return array|WP_Error Exact existing Imports schema.
	 */
	private static function vwv_document( array $op, array $authority, string $root ): array|WP_Error {
		if ( ! empty( $op['target']['file'] ) ) {
			return self::vwv_error( 'append_bridge_required' );
		}
		$policy = isset( $authority['policy'] ) && is_array( $authority['policy'] ) ? VWV_Policy::vwv_validate( $authority['policy'] ) : self::vwv_error( 'policy' );
		$owner  = $authority['owner'] ?? 0;
		$path   = $root . '/payload.bin';
		if ( is_wp_error( $policy ) || ! is_int( $owner ) || 1 > $owner || ! get_userdata( $owner ) || ! is_file( $path ) || is_link( $path ) || filesize( $path ) !== $op['progress']['size'] || ! hash_equals( $op['progress']['sha256'], (string) hash_file( 'sha256', $path ) ) ) {
			return self::vwv_error( 'document' );
		}
		$version = substr( hash( 'sha256', 'version:' . $op['id'] ), 0, 24 );
		$member  = substr( hash( 'sha256', 'member:' . $op['id'] ), 0, 24 );
		$type    = wp_check_filetype( $op['name'] );
		$row     = array(
			'key'         => $op['id'],
			'kind'        => 'document',
			'title'       => $op['name'],
			'description' => '',
			'owner'       => $owner,
			'current'     => $version,
			'recipients'  => $policy['users'],
			'fields'      => array(),
			'policy'      => array( 'file' => $policy ),
			'passwords'   => array(),
			'versions'    => array(
				array(
					'key'     => $version,
					'created' => $op['created'],
					'notes'   => '',
					'members' => array(
						array(
							'key'    => $member,
							'name'   => $op['name'],
							'mime'   => $type['type'] ? $type['type'] : 'application/octet-stream',
							'size'   => $op['progress']['size'],
							'sha256' => $op['progress']['sha256'],
							'source' => array(
								'type' => 'local',
								'path' => 'payload.bin',
							),
						),
					),
				),
			),
			'package'     => array(),
		);
		return array(
			'schema'  => 1,
			'records' => array( $row ),
		);
	}

	/**
	 * Stages retained native plaintext members for the existing full-document append.
	 *
	 * Native export owns metadata, policy and version validation. The current reader
	 * bridge supplies each exact logical member; original private bytes are retained.
	 *
	 * @since 1.0.0
	 * @param array  $op Exact frozen append operation.
	 * @param array  $authority Current actual native authorization.
	 * @param string $root Certified denied operation root.
	 * @return array|WP_Error Full document and frozen native ID mappings.
	 */
	private static function vwv_append_document( array $op, array $authority, string $root ): array|WP_Error {
		$record = VWV_Store::vwv_record( $op['target']['file'] );
		if ( is_wp_error( $record ) || ( $record['current'] ?? '' ) !== $op['target']['expected_current'] || ! hash_equals( $op['target']['expected_manifest_sha256'], hash( 'sha256', wp_json_encode( $record ) ) ) ) {
			return self::vwv_error( 'target_changed' );
		}
		$export = VWV_Imports::vwv_export(
			array( $op['target']['file'] ),
			$op['actor'],
			'json',
			static function ( $file, $version, $member, $purpose, array $context, callable $consume ) use ( $op ): string|WP_Error {
				// The native reader resolves its own current actor policy and claim.
				if ( $file !== $op['target']['file'] || 'extract' !== $purpose ) {
					return self::vwv_error( 'reader' );
				}
				$result = self::vwv_with_reader(
					$op,
					array(
						'file'    => $file,
						'version' => $version,
						'member'  => $member,
					),
					static function ( array $descriptor, array $identity ) use ( $consume ): array|WP_Error {
						$hash = $consume( $descriptor, $identity );
						return is_wp_error( $hash ) ? $hash : array( 'sha256' => $hash );
					}
				);
				return is_wp_error( $result ) ? $result : $result['sha256'];
			}
		);
		if ( is_wp_error( $export ) || ! is_string( $export['body'] ?? $export['bytes'] ?? null ) ) {
			return is_wp_error( $export ) ? $export : self::vwv_error( 'native_export' );
		}
		$document = VWV_Imports::vwv_parse( 'json', $export['body'] ?? $export['bytes'] );
		if ( is_wp_error( $document ) || 1 !== count( $document['records'] ?? array() ) || 'document' !== ( $document['records'][0]['kind'] ?? '' ) ) {
			return self::vwv_error( 'append_package_bridge_required' );
		}
		$row      = $document['records'][0];
		$versions = array();
		$members  = array();
		$total    = $op['progress']['size'];
		$count    = 1;
		if ( 20 <= count( $row['versions'] ) ) {
			return self::vwv_error( 'native_version_limit' );
		}
		foreach ( $row['versions'] as &$version ) {
			$versions[ $version['key'] ] = $version['key'];
			foreach ( $version['members'] as &$member ) {
				$total += $member['size'];
				++$count;
				if ( 67108864 < $member['size'] || 268435456 < $total || 100 < $count ) {
					return self::vwv_error( 'native_document_limit' );
				}
				$name = 'prior-' . $version['key'] . '-' . $member['key'] . '.bin';
				$copy = self::vwv_with_reader(
					$op,
					array(
						'file'    => $op['target']['file'],
						'version' => $version['key'],
						'member'  => $member['key'],
					),
					static function ( array $reader ) use ( $member, $root, $name, $op ): array|WP_Error {
						if ( $reader['size'] !== $member['size'] || $reader['sha256'] !== $member['sha256'] ) {
							return self::vwv_error( 'prior_reader' );
						}
						$path = $root . '/' . $name;
						if ( file_exists( $path ) || is_link( $path ) ) {
							return self::vwv_error( 'existing_output' );
						}
						$input  = new SplFileObject( $reader['path'], 'rb' );
						$output = new SplFileObject( $path, 'x+b' );
						$hash   = hash_init( 'sha256' );
						try {
							$copied = self::vwv_copy( $input, $output, $member['size'], $hash );
							if ( is_wp_error( $copied ) || ! $output->fflush() || ! hash_equals( $member['sha256'], hash_final( $hash ) ) || ! self::vwv_live( $op ) ) {
								return self::vwv_error( 'prior_copy' );
							}
							return array( 'copied' => true );
						} finally {
							$input  = null;
							$output = null;
						}
					}
				);
				if ( is_wp_error( $copy ) ) {
					return $copy;
				}
				$members[ $version['key'] ][ $member['key'] ] = $member['key'];
				$member['source']                             = array(
					'type' => 'local',
					'path' => $name,
				);
			}
			unset( $member );
		}
		unset( $version );
		$new = self::vwv_document( array_replace( $op, array( 'target' => array() ) ), $authority, $root );
		if ( is_wp_error( $new ) ) {
			return $new;
		}
		$row['current']    = $new['records'][0]['current'];
		$row['versions'][] = $new['records'][0]['versions'][0];
		$row['key']        = $op['id'];
		return array(
			'document' => array(
				'schema'  => 1,
				'records' => array( $row ),
			),
			'target'   => array(
				'id'                       => $op['target']['file'],
				'expected_current'         => $op['target']['expected_current'],
				'expected_manifest_sha256' => $op['target']['expected_manifest_sha256'],
				'source_generation'        => $row['current'],
				'versions'                 => $versions,
				'members'                  => $members,
			),
		);
	}

	/**
	 * Returns the internal source selector bound to an immutable operation.
	 *
	 * @since 1.0.0
	 * @param array $op Actual stored operation.
	 * @return string Exact bounded existing Imports root selector.
	 */
	private static function vwv_selector( array $op ): string {
		return 'remote-' . substr( $op['id'], 0, 48 );
	}

	/**
	 * Supplies the sole Source runtime resolver only during the genuine worker.
	 *
	 * @since 1.0.0
	 * @param string $operation Actual Imports operation.
	 * @param int    $actor Actual saved manager.
	 * @param string $selector Internal source selector.
	 * @param int    $file Optional native target.
	 * @return array|WP_Error|null Native context or null for another engine's selector.
	 */
	public static function vwv_import_context( string $operation, int $actor, string $selector, int $file = 0 ): array|WP_Error|null {
		$export = 'export' === $operation && '' === $selector && 0 < $file;
		if ( ! str_starts_with( $selector, 'remote-' ) && ! $export ) {
			return null;
		}
		if ( ! self::$vwv_worker ) {
			return $export ? null : self::vwv_error( 'claim' );
		}
		$op = self::vwv_operation( self::$vwv_worker['receipt'] );
		if ( $export && ( is_wp_error( $op ) || ( $op['target']['file'] ?? 0 ) !== $file ) ) {
			return null;
		}
		if ( is_wp_error( $op ) || ! self::vwv_live( $op ) || ( ! $export && self::vwv_selector( $op ) !== $selector ) || $op['actor'] !== $actor || 'import' !== $op['command'] || ( ! $export && ( ! in_array( $operation, array( 'prepare', 'step', 'status', 'apply', 'verify' ), true ) || 0 !== $file ) ) ) {
			return self::vwv_error( 'source_context' );
		}
		$workspace = self::vwv_workspace( $op );
		$authority = self::vwv_bridge( 'authorize', array( $op, self::$vwv_worker ) );
		if ( is_wp_error( $workspace ) || is_wp_error( $authority ) || true !== ( $authority['allowed'] ?? null ) ) {
			return self::vwv_error( 'source_context' );
		}
		$certificate = $export ? array() : self::vwv_bridge( 'boundary', array( $op, $workspace, self::$vwv_worker ) );
		if ( is_wp_error( $certificate ) ) {
			return $certificate;
		}
		$result = array(
			'enabled'          => true,
			'actor'            => $actor,
			'revision'         => $workspace['revision'],
			'job'              => hash( 'sha256', wp_json_encode( self::$vwv_worker ) ),
			'context'          => $export ? ( $authority['context'] ?? array() ) : array(
				'provider'          => $op['provider'],
				'binding'           => $op['binding'],
				'operation'         => $op['id'],
				'source_generation' => $op['progress']['remote_receipt'] ?? '',
			),
			'root'             => $export ? '' : $workspace['root'],
			'owner'            => $authority['owner'] ?? 0,
			'policy'           => $authority['policy'] ?? array(),
			'job_facts'        => array(
				'type'    => 'vwv_remote',
				'id'      => self::$vwv_worker['id'],
				'payload' => self::$vwv_worker['payload'],
			),
			'private_boundary' => $certificate,
			'configuration'    => $workspace['configuration'],
		);
		if ( ! $export && isset( $op['progress']['target'], $op['progress']['batch'] ) ) {
			$state = VWV_Admission::vwv_read();
			$row   = is_wp_error( $state ) ? null : ( $state['imports']['batches'][ $op['progress']['batch'] ]['rows'][0] ?? null );
			if ( ! is_array( $row ) || ! self::vwv_hex( $row['operation'] ?? null, 64 ) ) {
				return self::vwv_error( 'import_claim' );
			}
			$result['target']              = $op['progress']['target'];
			$result['target']['operation'] = $row['operation'];
		}
		return $result;
	}

	/**
	 * Mirrors an exact native reader without removing or replacing the local source.
	 *
	 * @since 1.0.0
	 * @param array $op Actual active operation.
	 * @param array $authority Current authorized destination fields.
	 * @return array|WP_Error Accepted provider write or preserved uncertain state.
	 */
	private static function vwv_mirror_step( array $op, array $authority ): array|WP_Error {
		return self::vwv_with_reader(
			$op,
			array(),
			static function ( array $reader ) use ( $op, $authority ): array|WP_Error {
				return self::vwv_mirror_bytes( $op, $authority, $reader );
			}
		);
	}

	/**
	 * Consumes one genuine private plaintext reader only within its callback lifetime.
	 *
	 * @since 1.0.0
	 * @param array    $op Actual claimed operation.
	 * @param array    $member Exact optional retained member selection.
	 * @param callable $consume Synchronous local consumer returning a pathless result.
	 * @return array|WP_Error Actual consumer result or unavailable reader.
	 */
	private static function vwv_with_reader( array $op, array $member, callable $consume ): array|WP_Error {
		$calls  = 0;
		$result = self::vwv_error( 'reader' );
		$reply  = self::vwv_bridge(
			'reader',
			array(
				$op,
				self::$vwv_worker,
				$member,
				static function ( array $descriptor, array $identity ) use ( &$calls, &$result, $consume, $op ): array|WP_Error {
					++$calls;
					$path = $descriptor['absolute_path'] ?? $descriptor['path'] ?? null;
					if ( 1 !== $calls || ! self::vwv_live( $op ) || ! is_string( $path ) || ! is_int( $descriptor['size'] ?? null ) || 0 > $descriptor['size'] || ! self::vwv_hex( $descriptor['sha256'] ?? null, 64 ) || ! is_file( $path ) || is_link( $path ) || filesize( $path ) !== $descriptor['size'] || ! hash_equals( $descriptor['sha256'], (string) hash_file( 'sha256', $path ) ) ) {
						$result = self::vwv_error( 'reader' );
						return $result;
					}
					$descriptor['path'] = $path;
					$result = $consume( $descriptor, $identity );
					return $result;
				},
			)
		);
		return is_wp_error( $reply ) ? $reply : ( 1 === $calls && $result === $reply ? $result : self::vwv_error( 'reader_lifetime' ) );
	}

	/**
	 * Reads and transfers plaintext while the genuine reader lease remains alive.
	 *
	 * @since 1.0.0
	 * @param array $op Actual active operation.
	 * @param array $authority Current authorized destination fields.
	 * @param array $reader Verified request-local plaintext descriptor.
	 * @return array|WP_Error Actual provider result without a temporary path.
	 */
	private static function vwv_mirror_bytes( array $op, array $authority, array $reader ): array|WP_Error {
		$connection = self::vwv_connection( $op['provider'] );
		if ( is_wp_error( $reader ) || is_wp_error( $connection ) || ! is_string( $reader['path'] ?? null ) || ! is_int( $reader['size'] ?? null ) || ! self::vwv_hex( $reader['sha256'] ?? null, 64 ) || ! is_file( $reader['path'] ) || is_link( $reader['path'] ) || filesize( $reader['path'] ) !== $reader['size'] || ! hash_equals( $reader['sha256'], (string) hash_file( 'sha256', $reader['path'] ) ) ) {
			return self::vwv_error( 'reader' );
		}
		$state    = VWV_Admission::vwv_read();
		$mappings = is_wp_error( $state ) ? null : ( $state['remote_runtime']['mappings'] ?? array() );
		if ( ! is_array( $mappings ) || 2000 <= count( $mappings ) ) {
			return self::vwv_error( 'mapping_capacity' );
		}
		$storage = in_array( $op['provider'], array( 's3', 'r2', 'wasabi', 'digitalocean' ), true );
		$input   = is_array( $authority['input'] ?? null ) ? $authority['input'] : array();
		if ( ! $storage ) {
			return self::vwv_error( 'mirror_provider' );
		}
		if ( isset( $op['progress']['source_sha256'] ) && ( $op['progress']['source_sha256'] !== $reader['sha256'] || $op['progress']['size'] !== $reader['size'] || hash( 'sha256', wp_json_encode( $input ) ) !== $op['progress']['destination'] ) ) {
			return self::vwv_error( 'source_changed' );
		}
		$input['download_name'] = $reader['name'] ?? '';
		$input['content_type']  = 'application/octet-stream';
		$multipart              = $reader['size'] > $connection['config']['max_bytes'];
		if ( $multipart && 5242880 > $connection['config']['max_bytes'] ) {
			return self::vwv_error( 'multipart_chunk_configuration' );
		}
		if ( $multipart && 'start' === $op['phase'] ) {
			$input['total'] = $reader['size'];
			$reply          = VWV_Remote::vwv_request( $op['provider'], 'multipart_start', $input, $op['binding'] );
			if ( is_wp_error( $reply ) || ! self::vwv_hex( $reply['handle'] ?? null, 64 ) ) {
				return is_wp_error( $reply ) ? $reply : self::vwv_error( 'multipart_response' );
			}
			$op['progress'] = array(
				'handle'        => $reply['handle'],
				'offset'        => 0,
				'size'          => $reader['size'],
				'source_sha256' => $reader['sha256'],
				'destination'   => hash( 'sha256', wp_json_encode( $authority['input'] ) ),
				'parts'         => array(),
			);
			$op['phase']    = 'parts';
			return $op;
		}
		if ( $multipart && 'finish' === $op['phase'] ) {
			$reply = VWV_Remote::vwv_request(
				$op['provider'],
				'multipart_complete',
				array(
					'handle' => $op['progress']['handle'],
					'parts'  => $op['progress']['parts'],
				),
				$op['binding']
			);
			if ( is_wp_error( $reply ) ) {
				return $reply;
			}
			$ack = self::vwv_object_ack( $op, $reader, $authority['input'], $reply );
			if ( is_wp_error( $ack ) ) {
				return $ack;
			}
			$op['status'] = 'complete';
			$op['phase']  = 'mirrored';
			$op['result'] = array(
				'sha256'         => $reader['sha256'],
				'size'           => $reader['size'],
				'object'         => $ack,
				'retained_local' => true,
			);
			return $op;
		}
		$offset = $multipart ? $op['progress']['offset'] : 0;
		$length = min( $connection['config']['max_bytes'], $reader['size'] - $offset );
		$stream = new SplFileObject( $reader['path'], 'rb' );
		try {
			$body = 0 === $stream->fseek( $offset ) ? ( 0 === $length ? '' : $stream->fread( $length ) ) : false;
		} finally {
			$stream = null;
		}
		if ( ! is_string( $body ) || strlen( $body ) !== $length || ( ! $multipart && ! hash_equals( $reader['sha256'], hash( 'sha256', $body ) ) ) || ! hash_equals( $reader['sha256'], (string) hash_file( 'sha256', $reader['path'] ) ) || ! self::vwv_live( $op ) ) {
			return self::vwv_error( 'source_changed' );
		}
		if ( $multipart ) {
			$input = array(
				'handle'      => $op['progress']['handle'],
				'part_number' => count( $op['progress']['parts'] ) + 1,
			);
		}
		$input['body'] = $body;
		$reply         = VWV_Remote::vwv_request( $op['provider'], $multipart ? 'multipart_part' : 'put', $input, $op['binding'] );
		if ( is_wp_error( $reply ) ) {
			return $reply;
		}
		if ( $multipart ) {
			$etag   = $reply['data']['etag'] ?? '';
			$handle = $reply['handle'] ?? $op['progress']['handle'];
			if ( ! is_string( $etag ) || '' === $etag || 1024 < strlen( $etag ) || ! self::vwv_hex( $handle, 64 ) ) {
				return self::vwv_error( 'multipart_response' );
			}
			$op['progress']['handle']  = $handle;
			$op['progress']['parts'][] = array(
				'number' => $input['part_number'],
				'etag'   => $etag,
			);
			$op['progress']['offset'] += $length;
			$op['phase']               = $op['progress']['offset'] === $reader['size'] ? 'finish' : 'parts';
			return $op;
		}
		$ack = self::vwv_object_ack( $op, $reader, $authority['input'], $reply );
		if ( is_wp_error( $ack ) ) {
			return $ack;
		}
		$op['status'] = 'complete';
		$op['phase']  = 'mirrored';
		$op['result'] = array(
			'sha256'         => $reader['sha256'],
			'size'           => $reader['size'],
			'object'         => $ack,
			'retained_local' => true,
		);
		return $op;
	}

	/**
	 * Returns the bounded private runtime namespace without silently resetting it.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Actual namespace.
	 */
	private static function vwv_state(): array|WP_Error {
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$runtime = $state['remote_runtime'] ?? array(
			'schema'     => 1,
			'operations' => array(),
		);
		return is_array( $runtime ) && 1 === ( $runtime['schema'] ?? null ) && is_array( $runtime['operations'] ?? null ) && 128 >= count( $runtime['operations'] ) ? $runtime : self::vwv_error( 'state' );
	}

	/**
	 * Mutates only the owned namespace through pure existing Admission CAS.
	 *
	 * @since 1.0.0
	 * @param callable $callback Pure bounded transition.
	 * @return array|WP_Error Accepted owned namespace.
	 */
	private static function vwv_change( callable $callback ): array|WP_Error {
		$result = VWV_Admission::vwv_change(
			static function ( $state ) use ( $callback ) {
				$runtime = $state['remote_runtime'] ?? array(
					'schema'     => 1,
					'operations' => array(),
				);
				if ( ! is_array( $runtime ) || 1 !== ( $runtime['schema'] ?? null ) || ! is_array( $runtime['operations'] ?? null ) || 128 < count( $runtime['operations'] ) ) {
					return self::vwv_error( 'state' );
				}
				$next = $callback( $runtime );
				if ( is_wp_error( $next ) ) {
					return $next;
				}
				$state['remote_runtime'] = $next;
				return $state;
			}
		);
		return is_wp_error( $result ) ? $result : $result['remote_runtime'];
	}

	/**
	 * Replaces only an exact own operation snapshot, retaining unrelated receipts.
	 *
	 * @since 1.0.0
	 * @param array $previous Expected complete operation.
	 * @param array $next Next complete operation.
	 * @return array|WP_Error Accepted operation.
	 */
	private static function vwv_replace( array $previous, array $next ): array|WP_Error {
		$mapping = null;
		$cloud   = 'mirror' === $next['command'] && 'complete' === $next['status'] && in_array( $next['provider'], array( 'drive', 'dropbox', 'onedrive' ), true );
		$storage = 'mirror' === $next['command'] && 'complete' === $next['status'] && in_array( $next['provider'], array( 's3', 'r2', 'wasabi', 'digitalocean' ), true );
		if ( 'complete' === $next['status'] && ( ( 'import' === $next['command'] && ! empty( $next['file'] ) ) || $cloud || $storage ) ) {
			$file   = ( $cloud || $storage ) ? $next['target']['file'] : $next['file'];
			$record = VWV_Store::vwv_record( $file );
			if ( is_wp_error( $record ) || 'protected' !== ( $record['status'] ?? null ) || ( ( $cloud || $storage ) && ( $record['current'] !== $next['target']['expected_current'] || hash( 'sha256', wp_json_encode( $record ) ) !== $next['target']['expected_manifest_sha256'] ) ) ) {
				return self::vwv_error( 'mapping_target' );
			}
			$source = $storage ? ( $next['result']['object']['source'] ?? null ) : ( $cloud ? $next['result']['source'] : $next['source'] );
			if ( $storage && ( ! is_array( $source ) || ! is_array( $next['result']['object'] ?? null ) ) ) {
				return self::vwv_error( 'object_acknowledgement' );
			}
			$mapping = array(
				'key'   => hash( 'sha256', $next['provider'] . ':' . $next['binding']['root'] . ':' . wp_json_encode( $source ) ),
				'value' => array(
					'file'            => $file,
					'receipt'         => $next['id'],
					'sha256'          => ( $cloud || $storage ) ? $next['result']['sha256'] : $next['progress']['sha256'],
					'binding'         => $next['binding'],
					'source'          => $source,
					'current'         => $record['current'],
					'manifest_sha256' => hash( 'sha256', wp_json_encode( $record ) ),
				),
			);
			if ( $storage ) {
				$mapping['value']['object'] = $next['result']['object'];
			}
		}
		++$next['revision'];
		$saved = self::vwv_change(
			static function ( $runtime ) use ( $previous, $next, $mapping ) {
				if ( ( $runtime['operations'][ $previous['id'] ] ?? null ) !== $previous ) {
					return self::vwv_error( 'conflict' );
				}
				$runtime['operations'][ $previous['id'] ] = $next;
				if ( is_array( $mapping ) ) {
					if ( ! isset( $runtime['mappings'][ $mapping['key'] ] ) && 2000 <= count( $runtime['mappings'] ?? array() ) ) {
						return self::vwv_error( 'mapping_capacity' );
					}
					$runtime['mappings'][ $mapping['key'] ] = $mapping['value'];
				}
				if ( 'complete' === $next['status'] && isset( $next['checkpoint'] ) ) {
					$scope                            = hash( 'sha256', $next['provider'] . ':' . $next['binding']['root'] );
					$runtime['checkpoints'][ $scope ] = $next['checkpoint'];
				}
				return $runtime;
			}
		);
		return is_wp_error( $saved ) ? $saved : $saved['operations'][ $previous['id'] ];
	}

	/**
	 * Runs cloud uploads inside the existing certified logical-reader lifetime.
	 *
	 * @since 1.0.0
	 * @param array $op Exact current claimed operation.
	 * @param array $authority Fresh configured subject authority.
	 * @return array|WP_Error Acknowledged next step or retained uncertainty.
	 */
	private static function vwv_upload_step( array $op, array $authority ): array|WP_Error {
		$selection = array(
			'file'    => $op['target']['file'],
			'version' => $op['target']['version'],
			'member'  => $op['target']['member'],
		);
		return self::vwv_with_reader(
			$op,
			$selection,
			static function ( array $reader ) use ( $op, $authority ): array|WP_Error {
				return self::vwv_upload_bytes( $op, $authority, $reader );
			}
		);
	}

	/**
	 * Prepares or acknowledges exactly one bounded provider upload effect.
	 *
	 * @since 1.0.0
	 * @param array $op Current exact operation and durable progress.
	 * @param array $authority Current scoped destination input.
	 * @param array $reader Callback-contained verified logical bytes.
	 * @return array|WP_Error Actual acknowledged progress, never speculative replay.
	 */
	private static function vwv_upload_bytes( array $op, array $authority, array $reader ): array|WP_Error {
		$connection = self::vwv_connection( $op['provider'] );
		if ( is_wp_error( $connection ) || ! self::vwv_live( $op ) || ! is_string( $reader['path'] ?? null ) || ! is_int( $reader['size'] ?? null ) || 0 > $reader['size'] || 17179869184 < $reader['size'] || ! self::vwv_hex( $reader['sha256'] ?? null, 64 ) ) {
			return self::vwv_error( 'reader' );
		}
		if ( 'start' === $op['phase'] ) {
			$input = self::vwv_destination( $op, $authority );
			if ( is_wp_error( $input ) ) {
				return $input;
			}
			$op['progress'] = array(
				'input'         => $input,
				'size'          => $reader['size'],
				'source_sha256' => $reader['sha256'],
				'offset'        => 0,
				'handle'        => '',
			);
			$op['phase']    = 'upload_prepared';
			return $op;
		}
		$progress = $op['progress'];
		if ( ( $progress['size'] ?? null ) !== $reader['size'] || ( $progress['source_sha256'] ?? null ) !== $reader['sha256'] || ! is_array( $progress['input'] ?? null ) || ! is_int( $progress['offset'] ?? null ) || 0 > $progress['offset'] || $progress['offset'] > $reader['size'] ) {
			return self::vwv_error( 'source_changed' );
		}
		if ( 'upload_verify' === $op['phase'] ) {
			return self::vwv_upload_verified( $op );
		}
		$input = $progress['input'];
		$limit = $connection['config']['max_bytes'];
		$unit  = 'drive' === $op['provider'] ? 262144 : ( 'onedrive' === $op['provider'] ? 327680 : 1 );
		$chunk = intdiv( $limit, $unit ) * $unit;
		if ( 0 === $reader['size'] ) {
			if ( 'upload_prepared' !== $op['phase'] ) {
				return self::vwv_error( 'upload_phase' );
			}
			$input['body'] = '';
			$verb          = 'put';
		} elseif ( 'upload_prepared' === $op['phase'] ) {
			if ( $reader['size'] > $limit && 0 === $chunk ) {
				return self::vwv_error( 'chunk_configuration' );
			}
			$input['total'] = $reader['size'];
			if ( 'dropbox' === $op['provider'] ) {
				$input['body'] = '';
			}
			$reply = VWV_Remote::vwv_request( $op['provider'], 'upload_start', $input, $op['binding'] );
			if ( is_wp_error( $reply ) || ! self::vwv_hex( $reply['handle'] ?? null, 64 ) || ! self::vwv_live( $op ) ) {
				return is_wp_error( $reply ) ? $reply : self::vwv_error( 'upload_response' );
			}
			$op['progress']['handle'] = $reply['handle'];
			$op['phase']              = 'upload_parts';
			return $op;
		} elseif ( 'upload_finish' === $op['phase'] && 'dropbox' === $op['provider'] ) {
			$input = array(
				'handle' => $progress['handle'],
				'offset' => $progress['offset'],
				'body'   => '',
			);
			$verb  = 'upload_finish';
		} elseif ( 'upload_parts' === $op['phase'] ) {
			$remaining = $reader['size'] - $progress['offset'];
			$length    = min( $remaining, $remaining > $limit ? $chunk : $limit );
			if ( 1 > $length ) {
				return self::vwv_error( 'chunk_configuration' );
			}
			$stream = new SplFileObject( $reader['path'], 'rb' );
			try {
				$body = 0 === $stream->fseek( $progress['offset'] ) ? $stream->fread( $length ) : false;
			} finally {
				$stream = null;
			}
			if ( ! is_string( $body ) || strlen( $body ) !== $length || ! hash_equals( $reader['sha256'], (string) hash_file( 'sha256', $reader['path'] ) ) || ! self::vwv_live( $op ) ) {
				return self::vwv_error( 'source_changed' );
			}
			$input = array(
				'handle' => $progress['handle'],
				'offset' => $progress['offset'],
				'total'  => $reader['size'],
				'body'   => $body,
			);
			$verb  = 'upload_part';
		} else {
			return self::vwv_error( 'upload_phase' );
		}
		$reply = VWV_Remote::vwv_request( $op['provider'], $verb, $input, $op['binding'] );
		if ( is_wp_error( $reply ) || ! self::vwv_live( $op ) ) {
			return is_wp_error( $reply ) ? $reply : self::vwv_error( 'claim' );
		}
		$data     = $reply['data'];
		$next     = $progress['offset'] + strlen( $input['body'] );
		$complete = 'put' === $verb || 'upload_finish' === $verb || true === ( $data['complete'] ?? null );
		if ( 'dropbox' === $op['provider'] && 'upload_part' === $verb ) {
			if ( ( $data['offset'] ?? null ) !== $next ) {
				return self::vwv_error( 'upload_offset' );
			}
			$op['progress']['offset'] = $next;
			$op['progress']['handle'] = $reply['handle'] ?? $progress['handle'];
			$op['phase']              = $next === $reader['size'] ? 'upload_finish' : 'upload_parts';
			return $op;
		}
		if ( ! $complete ) {
			$acknowledged = 'drive' === $op['provider'] ? ( $data['offset'] ?? null ) : null;
			if ( 'onedrive' === $op['provider'] && ( $data['next_ranges'] ?? null ) === array( $next . '-' ) ) {
				$acknowledged = $next;
			}
			if ( $next >= $reader['size'] || $acknowledged !== $next ) {
				return self::vwv_error( 'upload_offset' );
			}
			$op['progress']['offset'] = $next;
			$op['progress']['handle'] = $reply['handle'] ?? $progress['handle'];
			return $op;
		}
		if ( $next !== $reader['size'] ) {
			return self::vwv_error( 'upload_completion' );
		}
		$item = $data['item'] ?? ( $data['data'] ?? null );
		$id   = is_array( $item ) ? ( $item['id'] ?? null ) : null;
		if ( ! is_string( $id ) || '' === $id || 256 < strlen( $id ) || preg_match( '/[\x00-\x1f\x7f]/', $id ) || ( 'replace' === $op['target']['intent'] && ( $progress['input']['expected_id'] ?? null ) !== $id ) ) {
			return self::vwv_error( 'upload_identity' );
		}
		$op['progress']['uploaded_id']       = $id;
		$op['progress']['offset']            = $next;
		$op['progress']['transport_receipt'] = hash( 'sha256', wp_json_encode( $data ) );
		$op['phase']                         = 'upload_verify';
		return $op;
	}

	/**
	 * Freezes a scoped provider destination and its actual write precondition.
	 *
	 * @since 1.0.0
	 * @param array $op Current operation selecting an opaque native browse result.
	 * @param array $authority Trusted source-derived filename and MIME.
	 * @return array|WP_Error Scoped immutable provider input or explicit review.
	 */
	private static function vwv_destination( array $op, array $authority ): array|WP_Error {
		if ( 'dropbox' === $op['provider'] && 'create' === $op['target']['intent'] ) {
			$connection = self::vwv_connection( 'dropbox' );
			if ( is_wp_error( $connection ) ) {
				return $connection;
			}
			$path = $op['source']['path'] ?? $connection['config']['root_path'];
			return array(
				'path' => rtrim( $path, '/' ) . '/' . $authority['input']['name'],
				'name' => $authority['input']['name'],
				'mime' => $authority['input']['mime'],
			);
		}
		$reply = VWV_Remote::vwv_request( $op['provider'], 'metadata', $op['source'], $op['binding'] );
		$item  = is_wp_error( $reply ) ? null : ( $reply['data']['item'] ?? null );
		if ( is_wp_error( $reply ) || ! is_array( $item ) || ! self::vwv_live( $op ) ) {
			return is_wp_error( $reply ) ? $reply : self::vwv_error( 'destination' );
		}
		$folder = 'drive' === $op['provider'] ? 'application/vnd.google-apps.folder' === ( $item['mimeType'] ?? null ) : ( 'dropbox' === $op['provider'] ? 'folder' === ( $item['.tag'] ?? null ) : isset( $item['folder'] ) );
		$intent = $op['target']['intent'];
		if ( ( 'create' === $intent ) !== $folder || ( 'drive' === $op['provider'] && ! $folder && str_starts_with( $item['mimeType'] ?? '', 'application/vnd.google-apps.' ) ) ) {
			return self::vwv_error( 'destination_kind' );
		}
		$input = $op['source'];
		if ( 'create' === $intent ) {
			$input['name'] = $authority['input']['name'];
			$input['mime'] = $authority['input']['mime'];
			if ( 'dropbox' === $op['provider'] ) {
				$input['path'] = rtrim( $item['path_lower'] ?? '', '/' ) . '/' . $input['name'];
			}
		} else {
			$guard = 'dropbox' === $op['provider'] ? ( $item['rev'] ?? '' ) : ( $item['_etag'] ?? '' );
			if ( ! is_string( $guard ) || '' === $guard || 1024 < strlen( $guard ) ) {
				return self::vwv_error( 'destination_precondition' );
			}
			$input[ 'dropbox' === $op['provider'] ? 'expected_rev' : 'expected_etag' ] = $guard;
			$input['name']        = $item['name'] ?? '';
			$input['mime']        = $authority['input']['mime'] ?? 'application/octet-stream';
			$input['expected_id'] = $item['id'] ?? '';
		}
		return $input;
	}

	/**
	 * Verifies the acknowledged final native provider identity without rewriting bytes.
	 *
	 * @since 1.0.0
	 * @param array $op Exact upload receipt awaiting scoped metadata readback.
	 * @return array|WP_Error Verified terminal result or retained uncertainty.
	 */
	private static function vwv_upload_verified( array $op ): array|WP_Error {
		$source = 'dropbox' === $op['provider'] ? array( 'path' => $op['progress']['input']['path'] ) : array( 'id' => $op['progress']['uploaded_id'] );
		$reply  = VWV_Remote::vwv_request( $op['provider'], 'metadata', $source, $op['binding'] );
		$item   = is_wp_error( $reply ) ? null : ( $reply['data']['item'] ?? null );
		$size   = is_array( $item ) ? ( $item['size'] ?? null ) : null;
		if ( is_string( $size ) && ctype_digit( $size ) && 18 >= strlen( $size ) ) {
			$size = (int) $size;
		}
		if ( is_wp_error( $reply ) || ! is_array( $item ) || ( $item['id'] ?? null ) !== $op['progress']['uploaded_id'] || $size !== $op['progress']['size'] || ( $item['name'] ?? null ) !== $op['progress']['input']['name'] || ! self::vwv_live( $op ) ) {
			return is_wp_error( $reply ) ? $reply : self::vwv_error( 'upload_readback' );
		}
		$op['status'] = 'complete';
		$op['phase']  = 'uploaded';
		$op['result'] = array(
			'source'            => $source,
			'provider_id'       => $item['id'],
			'sha256'            => $op['progress']['source_sha256'],
			'size'              => $size,
			'transport_receipt' => $op['progress']['transport_receipt'],
			'metadata_receipt'  => hash( 'sha256', wp_json_encode( $item ) ),
			'retained_local'    => true,
		);
		return $op;
	}

	/**
	 * Deletes only an explicitly selected current mapped remote file.
	 *
	 * @since 1.0.0
	 * @param array $op Exact claimed delete intent.
	 * @param array $authority Fresh original manager and mapping authority.
	 * @return array|WP_Error Prepared precondition or acknowledged terminal effect.
	 */
	private static function vwv_remote_delete_step( array $op, array $authority ): array|WP_Error {
		if ( 'start' === $op['phase'] ) {
			$input = self::vwv_destination( $op, $authority );
			if ( is_wp_error( $input ) ) {
				return $input;
			}
			$op['progress']['input'] = $input;
			$op['phase']             = 'delete_prepared';
			return $op;
		}
		if ( 'delete_prepared' !== $op['phase'] || ! is_array( $op['progress']['input'] ?? null ) || ! self::vwv_live( $op ) ) {
			return self::vwv_error( 'delete_phase' );
		}
		$reply = VWV_Remote::vwv_request( $op['provider'], 'delete', $op['progress']['input'], $op['binding'] );
		if ( is_wp_error( $reply ) || ! self::vwv_live( $op ) ) {
			return is_wp_error( $reply ) ? $reply : self::vwv_error( 'claim' );
		}
		$data     = $reply['data'];
		$expected = $op['progress']['input']['expected_id'] ?? '';
		$deleted  = 'onedrive' === $op['provider'] ? 204 === ( $data['status'] ?? null ) : ( 200 === ( $data['status'] ?? null ) && ( 'dropbox' === $op['provider'] ? ( $data['data']['metadata']['id'] ?? null ) === $expected : ( $data['data']['id'] ?? null ) === $expected ) );
		if ( ! $deleted || '' === $expected ) {
			return self::vwv_error( 'delete_acknowledgement' );
		}
		$op['status'] = 'complete';
		$op['phase']  = 'remote_deleted';
		$op['result'] = array(
			'transport_receipt' => hash( 'sha256', wp_json_encode( $reply['data'] ) ),
			'retained_local'    => true,
		);
		return $op;
	}

	/**
	 * Delegates an authenticated removal to the optional native retirement bridge.
	 *
	 * @since 1.0.0
	 * @param array $op Exact live changes operation.
	 * @param array $item Authenticated provider removal, never scope loss.
	 * @return array|WP_Error Exact native receipt or explicit unsupported review.
	 */
	private static function vwv_retire_step( array $op, array $item ): array|WP_Error {
		$result = self::vwv_bridge( 'retire', array( $op, self::$vwv_worker, $item ) );
		if ( is_wp_error( $result ) || ! is_int( $result['file'] ?? null ) || 1 > $result['file'] || ! self::vwv_hex( $result['receipt'] ?? null, 64 ) || ! self::vwv_live( $op ) ) {
			return is_wp_error( $result ) ? $result : self::vwv_error( 'retirement_receipt' );
		}
		return $result;
	}

	/**
	 * Recognizes exact lower-case immutable identities without coercion.
	 *
	 * @since 1.0.0
	 * @param mixed $value Untrusted candidate.
	 * @param int   $length Required hexadecimal width.
	 * @return bool Exact identity match.
	 */
	private static function vwv_hex( mixed $value, int $length ): bool {
		return is_string( $value ) && strlen( $value ) === $length && 1 === preg_match( '/^[a-f0-9]+$/D', $value );
	}

	/**
	 * Returns a safe non-success with local preservation and setup boundaries.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable nonsecret failure reason.
	 * @return WP_Error Honest incomplete operation.
	 */
	private static function vwv_error( string $reason ): WP_Error {
		return new WP_Error(
			'vwv_remote_runtime_' . $reason,
			__( 'The remote operation needs review or configuration. Existing local files are retained.', 'vaultweave' ),
			array(
				'reason'         => $reason,
				'retained_local' => true,
			)
		);
	}

	/**
	 * Creates an exact response for provider endpoint verification only.
	 *
	 * @since 1.0.0
	 * @param string          $provider Approved provider.
	 * @param WP_REST_Request $request Actual native request.
	 * @return WP_REST_Response|WP_Error Plain response or denial.
	 */
	private static function vwv_verification( string $provider, WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$name   = 'onedrive' === $provider ? 'validationToken' : 'challenge';
		$method = 'onedrive' === $provider ? 'POST' : 'GET';
		$query  = $request->get_query_params();
		$value  = $query[ $name ] ?? null;
		$raw    = isset( $_SERVER['QUERY_STRING'] ) && is_string( $_SERVER['QUERY_STRING'] ) ? substr( sanitize_url( '?' . wp_unslash( $_SERVER['QUERY_STRING'] ) ), 1 ) : '';
		if ( $method !== $request->get_method() || ! is_string( $value ) || '' === $value || 4096 < strlen( $value ) || wp_check_invalid_utf8( $value ) !== $value || preg_match( '/[\x00-\x1f\x7f]/', $value ) || 8192 < strlen( $raw ) || isset( $query['_envelope'], $query['_jsonp'] ) || array_key_exists( '_envelope', $query ) || array_key_exists( '_jsonp', $query ) ) {
			return self::vwv_error( 'verification_input' );
		}
		$matches = 0;
		foreach ( explode( '&', $raw ) as $pair ) {
			$parts = explode( '=', $pair, 2 );
			if ( urldecode( $parts[0] ) === $name ) {
				++$matches;
				if ( urldecode( $parts[1] ?? '' ) !== $value ) {
					return self::vwv_error( 'verification_input' );
				}
			}
		}
		$connection = self::vwv_connection( $provider );
		$url        = rest_url( 'vaultweave/v1/remote/' . $provider );
		if ( 1 !== $matches || is_wp_error( $connection ) || 'https' !== wp_parse_url( $url, PHP_URL_SCHEME ) || ( 'onedrive' === $provider && ( $connection['config']['webhook_url'] ?? '' ) !== $url ) ) {
			return self::vwv_error( 'verification_setup' );
		}
		$response               = new WP_REST_Response(
			null,
			200,
			array(
				'Content-Type'           => 'text/plain; charset=UTF-8',
				'X-Content-Type-Options' => 'nosniff',
				'Cache-Control'          => 'no-store, private',
			)
		);
		self::$vwv_verification = array(
			'request'  => $request,
			'response' => $response,
			'body'     => $value,
			'provider' => $provider,
			'binding'  => $connection['binding'],
		);
		return $response;
	}

	/**
	 * Writes only the exact bound verification response through native output.
	 *
	 * @since 1.0.0
	 * @param bool             $served Existing native serving decision.
	 * @param WP_HTTP_Response $response Actual dispatched response.
	 * @param WP_REST_Request  $request Actual native request.
	 * @param WP_REST_Server   $server Native server instance.
	 * @return bool Whether the exact response was served.
	 */
	public static function vwv_serve_verification( bool $served, WP_HTTP_Response $response, WP_REST_Request $request, WP_REST_Server $server ): bool {
		$proof = self::$vwv_verification;
		if ( $served || ( $proof['request'] ?? null ) !== $request || ( $proof['response'] ?? null ) !== $response ) {
			return $served;
		}
		self::$vwv_verification = array();
		$current                = self::vwv_connection( $proof['provider'] );
		if ( is_wp_error( $current ) || $current['binding'] !== $proof['binding'] || 200 !== $response->get_status() || null !== $response->get_data() ) {
			status_header( 503 );
			$server->send_header( 'Cache-Control', 'no-store, private' );
			return true;
		}
		try {
			$output  = new SplFileObject( 'php://output', 'wb' );
			$written = $output->fwrite( $proof['body'] );
			if ( strlen( $proof['body'] ) !== $written ) {
				status_header( 503 );
			}
			return true;
		} catch ( RuntimeException $error ) {
			status_header( 503 );
			$server->send_header( 'Cache-Control', 'no-store, private' );
			return true;
		}
	}


	/**
	 * Advances one claimed channel effect, retaining ambiguous acknowledgements.
	 *
	 * @since 1.0.0
	 * @param array $op Exact current claimed operation.
	 * @return array|WP_Error Durable next phase or review requirement.
	 */
	private static function vwv_watch_step( array $op ): array|WP_Error {
		$provider = $op['provider'];
		if ( ! in_array( $provider, array( 'drive', 'onedrive' ), true ) || ! self::vwv_live( $op ) ) {
			return self::vwv_error( 'watch_provider' );
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$current = $state['remote']['providers'][ $provider ]['watch'] ?? array();
		$input   = array();
		$command = $op['command'];
		if ( 'watch_retiring' === $op['phase'] ) {
			$command               = 'watch_stop';
			$input['watch_ticket'] = $op['progress']['retiring'];
		} elseif ( 'watch_stop' === $command ) {
			$input['watch_ticket'] = $op['target']['watch_ticket'] ?? ( $current['ticket'] ?? '' );
		} elseif ( 'drive' === $provider ) {
			$command = 'watch';
			if ( 'start' === $op['phase'] ) {
				$reply = VWV_Remote::vwv_request( $provider, 'changes_start', array(), $op['binding'] );
				if ( is_wp_error( $reply ) || ! self::vwv_hex( $reply['handle'] ?? null, 64 ) ) {
					return is_wp_error( $reply ) ? $reply : self::vwv_error( 'watch_cursor' );
				}
				$op['progress'] = array(
					'cursor'   => $reply['handle'],
					'retiring' => $current['ticket'] ?? '',
				);
				$op['phase']    = 'watch_prepared';
				return $op;
			}
			$input['handle'] = $op['progress']['cursor'] ?? '';
		}
		$reply = VWV_Remote::vwv_request( $provider, $command, $input, $op['binding'] );
		if ( is_wp_error( $reply ) || ! self::vwv_live( $op ) ) {
			return is_wp_error( $reply ) ? $reply : self::vwv_error( 'claim' );
		}
		$op['result'] = array(
			'receipt'        => hash( 'sha256', (string) wp_json_encode( $reply ) ),
			'retained_local' => true,
		);
		if ( 'drive' === $provider && 'watch' === $command && '' !== ( $op['progress']['retiring'] ?? '' ) ) {
			$op['phase'] = 'watch_retiring';
			return $op;
		}
		$op['status'] = 'complete';
		$op['phase']  = 'watch_stop' === $command ? 'channel_stopped' : 'channel_active';
		return $op;
	}

	/**
	 * Adds bounded native fields to an existing nonce-protected operation form.
	 *
	 * @since 1.0.0
	 * @param string $form Existing complete form.
	 * @param array  $fields Exact named scalar hidden values.
	 * @param string $controls Escaped native controls.
	 * @return string Complete form.
	 */
	private static function vwv_fields( string $form, array $fields, string $controls = '' ): string {
		$hidden = '';
		foreach ( $fields as $name => $value ) {
			$hidden .= '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( (string) $value ) . '">';
		}
		return str_replace( '<button ', $hidden . $controls . '<button ', $form );
	}

	/**
	 * Renders a real exact source create, replace or delete command.
	 *
	 * @since 1.0.0
	 * @param string $provider Configured provider.
	 * @param string $selection Native signed source selection.
	 * @param string $intent Explicit remote effect.
	 * @return string Escaped controls and confirmation.
	 */
	private static function vwv_source_form( string $provider, string $selection, string $intent ): string {
		$id      = wp_unique_id( 'vwv-remote-member-' );
		$command = 'delete' === $intent ? 'remote_delete' : 'mirror';
		$label   = match ( $intent ) {
			'replace' => __( 'Replace this remote file', 'vaultweave' ),
			'delete' => __( 'Delete this mapped remote file', 'vaultweave' ),
			default => __( 'Create a remote copy', 'vaultweave' ),
		};
		$controls = '<fieldset><legend>' . esc_html( $label ) . '</legend><div class="vwv-field"><label for="' . esc_attr( $id ) . '">' . esc_html__( 'Protected local file ID', 'vaultweave' ) . '</label><div class="vwv-control"><input required type="number" min="1" step="1" name="file" id="' . esc_attr( $id ) . '"></div></div><div class="vwv-field"><label for="' . esc_attr( $id . '-version' ) . '">' . esc_html__( 'Version ID (blank uses current)', 'vaultweave' ) . '</label><div class="vwv-control"><input type="text" maxlength="24" pattern="[a-f0-9]{24}" name="version" id="' . esc_attr( $id . '-version' ) . '"></div></div><div class="vwv-field"><label for="' . esc_attr( $id . '-member' ) . '">' . esc_html__( 'Member ID (blank uses primary)', 'vaultweave' ) . '</label><div class="vwv-control"><input type="text" maxlength="24" pattern="[a-f0-9]{24}" name="member" id="' . esc_attr( $id . '-member' ) . '"></div></div>';
		if ( 'create' !== $intent ) {
			$controls .= '<label><input type="checkbox" name="confirm_effect" value="1" required>' . esc_html__( 'I understand this changes the selected remote file. Local originals remain.', 'vaultweave' ) . '</label>';
		}
		$controls .= '</fieldset>';
		$form      = self::vwv_fields( self::vwv_form( $command, $provider, $selection, $label ), array( 'intent' => $intent ), $controls );
		return 'create' === $intent ? $form : str_replace( 'type="submit"', 'type="submit" data-vwv-confirm="' . esc_attr__( 'Continue with this exact remote change? Local originals and version history remain.', 'vaultweave' ) . '"', $form );
	}

	/**
	 * Shows actual bounded operation metadata and available recovery commands.
	 *
	 * @since 1.0.0
	 * @param array $status Safe current operation DTO.
	 * @return string Escaped current status and native actions.
	 */
	private static function vwv_status_html( array $status ): string {
		$markup = '<dl>';
		foreach ( array( 'receipt', 'provider', 'command', 'status', 'phase', 'reason', 'offset', 'size', 'retirements', 'invalidation_id', 'invalidation_status', 'path_count' ) as $name ) {
			if ( isset( $status[ $name ] ) && is_scalar( $status[ $name ] ) ) {
				$markup .= '<dt>' . esc_html( $name ) . '</dt><dd>' . esc_html( (string) $status[ $name ] ) . '</dd>';
			}
		}
		$markup .= '</dl>';
		if ( 'invalidate' === $status['command'] ) {
			$markup .= '<p>' . esc_html__( 'Acceptance starts a cache refresh. Only the provider Completed status confirms completion. This does not revoke signed URLs.', 'vaultweave' ) . '</p>';
		}
		$fields  = array(
			'receipt'  => $status['receipt'],
			'revision' => $status['revision'],
		);
		$markup .= self::vwv_fields( self::vwv_form( 'status', $status['provider'], '', __( 'Refresh status', 'vaultweave' ) ), $fields );
		if ( 'complete' !== $status['status'] && 'cancelled' !== $status['status'] ) {
			$markup .= self::vwv_fields( self::vwv_form( 'resume', $status['provider'], '', __( 'Resume an unclaimed continuation', 'vaultweave' ) ), $fields );
		}
		if ( 'uncertain' === $status['status'] ) {
			$markup .= '<p>' . esc_html__( 'An effect may have occurred. Review requires genuine stopped-worker and effect evidence; a timeout never authorizes replay.', 'vaultweave' ) . '</p>';
			$markup .= self::vwv_fields( self::vwv_form( 'review', $status['provider'], '', __( 'Check reconciliation evidence', 'vaultweave' ) ), $fields );
		}
		return $markup;
	}
	/**
	 * Bind an actual storage acknowledgement to the pinned native source.
	 *
	 * @param array $op Exact running operation.
	 * @param array $reader Callback-lifetime logical source descriptor.
	 * @param array $destination Trusted scoped destination.
	 * @param array $reply Actual normalized provider acknowledgement.
	 * @return array|WP_Error Derived association or uncertainty error.
	 */
	private static function vwv_object_ack( array $op, array $reader, array $destination, array $reply ): array|WP_Error {
		$record   = VWV_Store::vwv_record( $op['target']['file'] );
		$identity = VWV_File_Runtime::vwv_identity( $op['target']['file'], $op['target']['version'], $op['target']['member'] );
		$etag     = $reply['data']['etag'] ?? null;
		$version  = $reply['data']['version_id'] ?? '';
		$key      = $destination['key'] ?? null;
		if ( ! self::vwv_live( $op ) || is_wp_error( $record ) || is_wp_error( $identity ) || 'protected' !== $record['status'] || $record['current'] !== $op['target']['expected_current'] || hash( 'sha256', wp_json_encode( $record ) ) !== $op['target']['expected_manifest_sha256'] || ( $reader['version'] ?? null ) !== $identity['version'] || ( $reader['member'] ?? null ) !== $identity['id'] || $identity['size'] !== $reader['size'] || $identity['sha256'] !== $reader['sha256'] || ! is_string( $etag ) || '' === $etag || 1024 < strlen( $etag ) || preg_match( '/[\x00-\x1f\x7f]/', $etag ) || ! is_string( $version ) || 2048 < strlen( $version ) || preg_match( '/[\x00-\x1f\x7f]/', $version ) || ! is_string( $key ) || '' === $key || 2048 < strlen( $key ) || ! self::vwv_hex( $op['effect'], 32 ) ) {
			return self::vwv_error( 'object_acknowledgement' );
		}
		$source = array( 'key' => $key );
		if ( '' !== $version && 'r2' !== $op['provider'] ) {
			$source['version_id'] = $version;
		}
		return array(
			'schema'                 => 1,
			'source'                 => $source,
			'version'                => $identity['version'],
			'member'                 => $identity['id'],
			'size'                   => $identity['size'],
			'sha256'                 => $identity['sha256'],
			'etag'                   => $etag,
			'version_id'             => $version,
			'operation'              => $op['id'],
			'effect'                 => $op['effect'],
			'acknowledgement_sha256' => hash(
				'sha256',
				wp_json_encode(
					array(
						'etag'       => $etag,
						'version_id' => $version,
					)
				)
			),
			'acknowledged_at'        => time(),
			'content_type'           => 'application/octet-stream',
			'download_name'          => $identity['name'],
		);
	}

	/**
	 * Acknowledge one invalidation or poll only its exact received identity.
	 *
	 * @param array $op Exact claimed operation.
	 * @param array $authority Current native association authority.
	 * @return array|WP_Error Next operation or retained uncertainty.
	 */
	private static function vwv_invalidate_step( array $op, array $authority ): array|WP_Error {
		$paths = $authority['paths'] ?? null;
		if ( 'cloudfront' !== $op['provider'] || ! is_array( $paths ) || ! array_is_list( $paths ) || 1 > count( $paths ) || 1000 < count( $paths ) ) {
			return self::vwv_error( 'invalidation_paths' );
		}
		$digest = hash( 'sha256', wp_json_encode( $paths ) );
		$poll   = 'invalidation_status' === $op['phase'];
		if ( $poll && ( ( $op['progress']['paths_sha256'] ?? null ) !== $digest || ! is_string( $op['progress']['invalidation_id'] ?? null ) || ! preg_match( '/^[A-Z0-9]{3,128}$/D', $op['progress']['invalidation_id'] ) ) ) {
			return self::vwv_error( 'invalidation_identity' );
		}
		if ( 60 <= ( $op['progress']['polls'] ?? 0 ) ) {
			return self::vwv_error( 'invalidation_poll_limit' );
		}
		$input = array(
			'paths'            => $paths,
			'caller_reference' => 'vwv-' . $op['id'],
		);
		if ( $poll ) {
			$input['invalidation_id'] = $op['progress']['invalidation_id'];
		}
		$reply = VWV_Remote::vwv_request( 'cloudfront', $poll ? 'invalidation_status' : 'invalidate', $input, $op['binding'] );
		$data  = is_wp_error( $reply ) ? array() : ( $reply['data'] ?? array() );
		if ( is_wp_error( $reply ) || ! self::vwv_live( $op ) || ! is_string( $data['invalidation_id'] ?? null ) || ! preg_match( '/^[A-Z0-9]{3,128}$/D', $data['invalidation_id'] ) || ! in_array( $data['status'] ?? null, array( 'InProgress', 'Completed' ), true ) || ( $poll && $data['invalidation_id'] !== $op['progress']['invalidation_id'] ) || false !== ( $data['revokes_signed_urls'] ?? null ) ) {
			return is_wp_error( $reply ) ? $reply : self::vwv_error( 'invalidation_acknowledgement' );
		}
		$op['progress'] = array(
			'invalidation_id'   => $data['invalidation_id'],
			'paths_sha256'      => $digest,
			'path_count'        => count( $paths ),
			'polls'             => ( $op['progress']['polls'] ?? 0 ) + ( $poll ? 1 : 0 ),
			'poll_after'        => time() + 60,
			'transport_receipt' => hash( 'sha256', wp_json_encode( $data ) ),
		);
		$op['result']   = array(
			'invalidation_id'     => $data['invalidation_id'],
			'invalidation_status' => $data['status'],
			'revokes_signed_urls' => false,
			'retained_local'      => true,
		);
		$op['phase']    = 'Completed' === $data['status'] ? 'cache_completed' : 'invalidation_status';
		$op['status']   = 'Completed' === $data['status'] ? 'complete' : 'running';
		return $op;
	}

	/**
	 * Render exact native member cache maintenance with native confirmation.
	 *
	 * @return string Escaped nonce-protected maintenance form.
	 */
	private static function vwv_invalidation_form(): string {
		$id       = wp_unique_id( 'vwv-remote-cache-' );
		$controls = '<fieldset><legend>' . esc_html__( 'Refresh the acknowledged CloudFront copy', 'vaultweave' ) . '</legend><div class="vwv-field"><label for="' . esc_attr( $id ) . '">' . esc_html__( 'Protected local file ID', 'vaultweave' ) . '</label><div class="vwv-control"><input required type="number" min="1" step="1" name="file" id="' . esc_attr( $id ) . '"></div></div><div class="vwv-field"><label for="' . esc_attr( $id . '-version' ) . '">' . esc_html__( 'Version ID (blank uses current)', 'vaultweave' ) . '</label><div class="vwv-control"><input type="text" maxlength="24" pattern="[a-f0-9]{24}" name="version" id="' . esc_attr( $id . '-version' ) . '"></div></div><div class="vwv-field"><label for="' . esc_attr( $id . '-member' ) . '">' . esc_html__( 'Member ID (blank uses primary)', 'vaultweave' ) . '</label><div class="vwv-control"><input type="text" maxlength="24" pattern="[a-f0-9]{24}" name="member" id="' . esc_attr( $id . '-member' ) . '"></div></div><label><input type="checkbox" name="confirm_effect" value="1" required>' . esc_html__( 'Refresh only the exact acknowledged object. Existing signed URLs are not revoked.', 'vaultweave' ) . '</label></fieldset>';
		$form     = self::vwv_fields( self::vwv_form( 'invalidate', 'cloudfront', '', __( 'Request cache refresh', 'vaultweave' ) ), array(), $controls );
		return str_replace( 'type="submit"', 'type="submit" data-vwv-confirm="' . esc_attr__( 'Refresh the cache for this exact native member?', 'vaultweave' ) . '"', $form );
	}
}
