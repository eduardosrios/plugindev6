<?php
/**
 * Forms service composition through existing publication, grants and jobs.
 *
 * @package VaultWeave
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Composes existing Forms, publication, grants and jobs without impersonation. */
final class VWV_Forms_Runtime {
	/**
	 * Request-local opaque evidence; never persisted or exported.
	 *
	 * @var array
	 */
	private static $vwv_proofs = array();

	/**
	 * One actual request-local sending observation; never durable authority.
	 *
	 * @since 1.0.0
	 * @var array|null
	 */
	private static $vwv_mail_observation = null;


	/**
	 * Registers structure and existing bridges; missing downstream APIs remain denied.
	 *
	 * @return true|WP_Error Actual structural registration or prerequisite failure.
	 */
	public static function vwv_register() {
		if ( ! class_exists( 'VWV_Forms' ) || ! class_exists( 'VWV_Forms_UI' ) ) {
			return self::vwv_error( 'foundation' );
		}
		VWV_Forms::vwv_set_bridge( array( __CLASS__, 'vwv_process' ) );
		VWV_Forms::vwv_set_validator( array( __CLASS__, 'vwv_evidence' ) );
		VWV_Forms::vwv_set_continuity( array( 'VWV_Forms_UI', 'vwv_continuity' ) );
		VWV_Forms::vwv_set_entry( array( 'VWV_Forms_UI', 'vwv_entry_evidence' ) );
		VWV_Forms::vwv_set_privacy(
			static function ( $state, $subjects, $operation ) {
				return is_callable( array( 'VWV_Reports', 'vwv_forms_privacy' ) ) ? VWV_Reports::vwv_forms_privacy( $state, $subjects, $operation ) : self::vwv_error( 'privacy' );
			}
		);
		return VWV_Forms::vwv_register();
	}

	/**
	 * Runs only the existing durable claimed receipt, outside CAS effects.
	 *
	 * @param array $receipt Native claimed receipt supplied by Forms.
	 * @return array|WP_Error Actual receipt summary, never a boolean effect proof.
	 */
	public static function vwv_process( array $receipt ) {
		if ( ! self::vwv_hex( $receipt['id'] ?? null, 64 ) || ! self::vwv_hex( $receipt['effect']['id'] ?? null, 32 ) || ! is_array( $receipt['uploads'] ?? null ) || ! is_array( $receipt['targets'] ?? null ) ) {
			return self::vwv_error( 'claim' );
		}
		$requirements = array( array( 'VWV_Forms', 'vwv_runtime_state' ) );
		if ( $receipt['uploads'] ) {
			$requirements[] = array( 'VWV_Vault', 'vwv_import_form' );
			$requirements[] = array( 'VWV_Source_Runtime', 'vwv_with_form_fence' );
		}
		if ( $receipt['targets'] || $receipt['uploads'] ) {
			$requirements[] = array( 'VWV_Delivery', 'vwv_issue_form' ); }
		foreach ( $requirements as $required ) {
			if ( ! is_callable( $required ) ) {
				return self::vwv_error( 'native_bridge' );
			}
		}
		$state = VWV_Admission::vwv_read();
		$live  = is_wp_error( $state ) ? $state : VWV_Forms::vwv_runtime_state( $state, $receipt['id'], $receipt['effect']['id'], 'effect' );
		if ( is_wp_error( $live ) || $live['receipt'] !== $receipt ) {
			return self::vwv_error( 'claim' );
		}
		$sources = array();
		$seen    = array();
		foreach ( $receipt['uploads'] as $ordinal => $upload ) {
			$source = self::vwv_native_source( $receipt, $upload );
			if ( is_wp_error( $source ) || isset( $seen[ $source['original'] ] ) ) {
				return is_wp_error( $source ) ? $source : self::vwv_error( 'duplicate_source' );
			}
			$seen[ $source['original'] ] = true;
			$sources[ $ordinal ]         = $source;
		}
		$items = array();
		foreach ( $sources as $ordinal => $source ) {
			$item    = $receipt['effect']['items'][ $ordinal ];
			$items[] = array(
				'item'      => $item['item'],
				'operation' => $item['operation'],
				'source'    => array_intersect_key( $source, array_flip( array( 'original', 'size', 'sha256' ) ) ),
			);
		}
		$handle   = self::vwv_mint( $receipt, 'reserve', array( 'items' => $items ), $sources );
		$reserved = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $receipt, $handle ) {
				return VWV_Forms::vwv_effect_state( $candidate, $receipt['id'], $receipt['effect']['id'], $handle );
			}
		);
		if ( is_wp_error( $reserved ) ) {
			return $reserved;
		}
		$outputs = array();
		foreach ( $sources as $ordinal => $source ) {
			$proof  = self::vwv_mint( $reserved['forms']['receipts'][ $receipt['id'] ], 'reserve', array( 'items' => $items ), $sources );
			$result = VWV_Source_Runtime::vwv_with_form_fence(
				$proof,
				static function () use ( $source, $proof ) {
					return VWV_Vault::vwv_import_form( $source['original'], $proof );
				}
			);
			if ( is_wp_error( $result ) ) {
				return $result;
			}
			$binding   = array(
				'receipt'   => $receipt['id'],
				'effect'    => $receipt['effect']['id'],
				'item'      => $items[ $ordinal ]['item'],
				'operation' => $items[ $ordinal ]['operation'],
				'file'      => $result,
			);
			$published = is_callable( array( 'VWV_Vault', 'vwv_form_publication' ) ) ? VWV_Vault::vwv_form_publication( $binding ) : self::vwv_error( 'publication_bridge' );
			if ( is_wp_error( $published ) ) {
				return $published;
			}
			$outputs[] = $published;
		}
		return self::vwv_prepare_links( $receipt['id'], $receipt['effect']['id'], $outputs );
	}

	/**
	 * Resolves only verified native sources whose actual local contract is known.
	 *
	 * @param array $receipt Current native receipt.
	 * @param array $upload Exact configured native descriptor.
	 * @return array|WP_Error Private source descriptor or explicit tool/setup failure.
	 */
	private static function vwv_native_source( array $receipt, array $upload ) {
		$source     = '';
		$root       = '';
		$attachment = 0;
		$identity   = null;
		if ( 'cf7' === $receipt['adapter'] && 'native_temporary' === ( $upload['source'] ?? null ) && doing_action( 'wpcf7_mail_sent' ) && function_exists( 'wpcf7_upload_tmp_dir' ) ) {
			$submission = WPCF7_Submission::get_instance();
			$native     = $submission instanceof WPCF7_Submission ? $submission->uploaded_files() : array();
			if ( ! $submission || 'mail_sent' !== $submission->get_status() || (int) $submission->get_contact_form()->id() !== $receipt['form'] || ! in_array( $upload['locator'], $native[ $upload['field'] ] ?? array(), true ) ) {
				return self::vwv_error( 'native_source' );
			}
			$source = $upload['locator'];
			$root   = wpcf7_upload_tmp_dir();
		} elseif ( 'gravity_forms' === $receipt['adapter'] && 'native_locator' === ( $upload['source'] ?? null ) ) {
			$native = VWV_Forms::vwv_gravity_source( $receipt, $upload );
			if ( is_wp_error( $native ) ) {
				return self::vwv_error( 'native_source' );
			}
			$source   = $native['source'];
			$root     = $native['root'];
			$identity = $native['identity'];
		} elseif ( 'wpforms' === $receipt['adapter'] && 'native_locator' === ( $upload['source'] ?? null ) ) {
			$native = self::vwv_wpforms_source( $receipt, $upload );
			if ( is_wp_error( $native ) ) {
				return $native;
			}
			$source = $native['source'];
			$root   = $native['root'];
		} elseif ( 'acf' === $receipt['adapter'] && 'attachment' === ( $upload['source'] ?? null ) ) {
			$post       = get_post( $receipt['form'] );
			$attachment = $upload['attachment'];
			$media      = get_post( $attachment );
			$nested     = count( $upload['rows'] ) || str_contains( $upload['field'], '.' );
			$field      = $nested ? VWV_Forms::vwv_acf_field( $upload['field'], $receipt['form'], $upload['rows'] ) : get_field_object( $upload['field'], $receipt['form'], false, true );
			$keys       = explode( '.', $upload['field'] );
			if ( is_wp_error( $field ) && 'vwv_forms_repeater_tool' === $field->get_error_code() ) {
				return self::vwv_error( 'repeater_tool' );
			}
			if ( ! $post || ! current_user_can( 'edit_post', $post->ID ) || ! $media || 'attachment' !== $media->post_type || ( get_current_user_id() !== (int) $media->post_author && ! current_user_can( 'manage_vwv' ) ) || ! is_array( $field ) || ( $field['key'] ?? null ) !== $keys[ count( $keys ) - 1 ] || ( $nested && ! in_array( $field['value'] ?? null, array( $attachment, (string) $attachment ), true ) ) || ! in_array( $field['type'] ?? null, array( 'file', 'image' ), true ) || (int) ( $field['value'] ?? 0 ) !== $attachment ) {
				return self::vwv_error( 'native_source' );
			}
			$source = get_attached_file( $attachment, true );
			$root   = wp_get_upload_dir()['basedir'];
		} else {
			return self::vwv_error( 'upload_tool' );
		}
		$path = is_string( $source ) ? realpath( $source ) : false;
		$base = is_string( $root ) ? realpath( $root ) : false;
		if ( ! $path || ! $base || is_link( $source ) || ! is_file( $path ) || ! is_readable( $path ) || ! VWV_Vault::vwv_contained( $path, $base ) ) {
			return self::vwv_error( 'native_source' );
		}
		$size = filesize( $path );
		$sha  = hash_file( 'sha256', $path );
		if ( null !== $identity && ( $size !== $identity['size'] || $sha !== $identity['sha256'] ) ) {
			return self::vwv_error( 'native_source' );
		}
		return is_int( $size ) && self::vwv_hex( $sha, 64 ) ? array(
			'original'   => wp_normalize_path( $path ),
			'root'       => wp_normalize_path( $base ),
			'size'       => $size,
			'sha256'     => $sha,
			'attachment' => $attachment,
			'field'      => $upload['field'],
			'rows'       => $upload['rows'],
		) : self::vwv_error( 'native_source' );
	}

	/**
	 * Resolves a completed WPForms upload through its saved entry and native root.
	 *
	 * Storage-disabled entries remain supported for existing non-upload mappings.
	 * This local upload path requires the provider's saved field and actor record.
	 *
	 * @since 1.0.0
	 * @param array $receipt Current successful native receipt.
	 * @param array $upload Exact configured native upload and ordinal.
	 * @return array|WP_Error Native local path/root pair or an explicit refusal.
	 */
	private static function vwv_wpforms_source( array $receipt, array $upload ) {
		$native = $receipt['native_id'] ?? '';
		$id     = is_string( $native ) ? (int) substr( $native, 6 ) : 0;
		$index  = $upload['rows'][0] ?? null;
		if ( ! doing_action( 'wpforms_process_complete' ) || $id < 1 || 'entry:' . $id !== $native || ! is_array( $upload['rows'] ?? null ) || ! array_is_list( $upload['rows'] ) || 1 !== count( $upload['rows'] ) || ! is_int( $index ) || $index < 0 || $index >= 100 || 0 !== ( $upload['attachment'] ?? null ) || get_current_user_id() !== ( $receipt['user'] ?? null ) ) {
			return self::vwv_error( 'native_source' );
		}
		if ( ! function_exists( 'wpforms' ) || ! function_exists( 'wpforms_upload_dir' ) || ! defined( 'WP_PLUGIN_DIR' ) ) {
			return self::vwv_error( 'upload_tool' );
		}
		try {
			$provider = wpforms();
			$entries  = is_object( $provider ) ? $provider->entry : null;
			if ( ! is_object( $entries ) || ! is_callable( array( $entries, 'get' ) ) ) {
				return self::vwv_error( 'upload_tool' );
			}
			$symbols = array( new ReflectionFunction( 'wpforms' ), new ReflectionFunction( 'wpforms_upload_dir' ), new ReflectionMethod( $entries, 'get' ) );
			$active  = get_option( 'active_plugins', array() );
			$owned   = false;
			foreach ( is_array( $active ) ? $active : array() as $plugin ) {
				if ( ! is_string( $plugin ) || 0 !== validate_file( $plugin ) || ! str_contains( $plugin, '/' ) ) {
					continue;
				}
				$entry = realpath( WP_PLUGIN_DIR . '/' . $plugin );
				if ( ! $entry ) {
					continue;
				}
				$owned = true;
				foreach ( $symbols as $symbol ) {
					$file = $symbol->getFileName();
					$file = $file ? realpath( $file ) : false;
					if ( ! $file || ( $file !== $entry && ! str_starts_with( $file, dirname( $entry ) . DIRECTORY_SEPARATOR ) ) ) {
						$owned = false;
						break;
					}
				}
				if ( $owned ) {
					break;
				}
			}
			if ( ! $owned ) {
				return self::vwv_error( 'upload_tool' );
			}
			$post = get_post( $receipt['form'] );
			if ( ! $post instanceof WP_Post || (string) $post->ID !== (string) $receipt['form'] || 'wpforms' !== $post->post_type || 'publish' !== $post->post_status ) {
				return self::vwv_error( 'native_source' );
			}
			$saved      = json_decode( $post->post_content, true );
			$definition = is_array( $saved['fields'] ?? null ) ? ( $saved['fields'][ $upload['field'] ] ?? null ) : null;
			if ( ! is_array( $definition ) || (string) ( $definition['id'] ?? '' ) !== $upload['field'] || 'file-upload' !== ( $definition['type'] ?? null ) || ! empty( $definition['media_library'] ) ) {
				return self::vwv_error( 'native_source' );
			}
			$entry = $entries->get( $id );
			if ( ! is_object( $entry ) || (string) ( $entry->entry_id ?? '' ) !== (string) $id || (string) ( $entry->form_id ?? '' ) !== (string) $receipt['form'] || (string) ( $entry->user_id ?? '' ) !== (string) $receipt['user'] || '' !== ( $entry->status ?? null ) || ! is_string( $entry->fields ?? null ) ) {
				return self::vwv_error( 'native_source' );
			}
			$fields = json_decode( $entry->fields, true );
			$field  = is_array( $fields ) ? ( $fields[ $upload['field'] ] ?? null ) : null;
			if ( ! is_array( $field ) || (string) ( $field['id'] ?? '' ) !== $upload['field'] || 'file-upload' !== ( $field['type'] ?? null ) || ! is_string( $field['value'] ?? null ) ) {
				return self::vwv_error( 'native_source' );
			}
			$values = explode( "\n", $field['value'] );
			if ( count( $values ) > 100 || ! isset( $values[ $index ] ) || ( $upload['locator'] ?? null ) !== $values[ $index ] ) {
				return self::vwv_error( 'native_source' );
			}
			if ( 'modern' === ( $field['style'] ?? null ) ) {
				$files = $field['value_raw'] ?? null;
				$file  = is_array( $files ) && array_is_list( $files ) && count( $files ) === count( $values ) ? ( $files[ $index ] ?? null ) : null;
			} else {
				$file = 0 === $index && 1 === count( $values ) && in_array( $field['style'] ?? 'classic', array( '', 'classic' ), true ) ? $field : null;
			}
			$url = $values[ $index ];
			if ( ! is_array( $file ) || ( $file['value'] ?? null ) !== $url || ! is_string( $file['file'] ?? null ) || '' === $file['file'] ) {
				return self::vwv_error( 'native_source' );
			}
			$directory = wpforms_upload_dir();
			if ( ! is_array( $directory ) || ! empty( $directory['error'] ) || ! is_string( $directory['path'] ?? null ) || ! is_string( $directory['url'] ?? null ) || '' === $directory['path'] || '' === $directory['url'] ) {
				return self::vwv_error( 'native_source' );
			}
			$prefix = trailingslashit( $directory['url'] );
			$parts  = wp_parse_url( $url );
			if ( ! str_starts_with( $url, $prefix ) || ! is_array( $parts ) || isset( $parts['query'] ) || isset( $parts['fragment'] ) ) {
				return self::vwv_error( 'native_source' );
			}
			$relative = rawurldecode( substr( $url, strlen( $prefix ) ) );
			$segments = explode( '/', $relative );
			if ( '' === $relative || strpbrk( $relative, "\\:\0" ) || array_intersect( $segments, array( '', '.', '..' ) ) || basename( $relative ) !== $file['file'] ) {
				return self::vwv_error( 'native_source' );
			}
			return array(
				'source' => trailingslashit( $directory['path'] ) . $relative,
				'root'   => $directory['path'],
			);
		} catch ( Throwable $error ) {
			return self::vwv_error( 'native_source' );
		}
	}


	/**
	 * Prepares native inactive grants, then activates only one complete candidate.
	 *
	 * @param string $receipt Receipt identity.
	 * @param string $claim Nonexpiring claim identity.
	 * @param array  $outputs Verified native immutable publications.
	 * @return array|WP_Error Actual completion and queue state.
	 */
	private static function vwv_prepare_links( $receipt, $claim, array $outputs ) {
		$state = VWV_Admission::vwv_read();
		$live  = is_wp_error( $state ) ? $state : VWV_Forms::vwv_runtime_state( $state, $receipt, $claim, 'effect' );
		if ( is_wp_error( $live ) || ! is_callable( array( 'VWV_Delivery', 'vwv_form_activation' ) ) ) {
			return self::vwv_error( 'grant_bridge' );
		}
		$row     = $live['receipt'];
		$mapping = $live['mapping'];
		$targets = $row['targets'];
		if ( $mapping['email']['enabled'] ) {
			foreach ( $outputs as $output ) {
				$targets[] = array(
					'file'     => $output['file'],
					'required' => '',
				);
			}
		}
		$grants = array();
		$files  = array();
		foreach ( $targets as $target ) {
			$file = $target['file'];
			if ( ! isset( $files[ $file ] ) ) {
				$proof       = self::vwv_mint( $row, 'issue', array( 'outputs' => $outputs ), array() );
				$constraints = array(
					'mode'     => $mapping['email']['enabled'] && 'bearer' === $mapping['email']['access'] ? 'bearer' : ( $row['user'] ? 'recipient' : 'bearer' ),
					'user'     => $row['user'],
					'starts'   => 0,
					'expires'  => time() + $mapping['email']['expires_seconds'],
					'max_uses' => $mapping['email']['max_uses'],
				);
				$prepared    = VWV_Delivery::vwv_issue_form( $file, $constraints, $proof );
				if ( is_wp_error( $prepared ) ) {
					return $prepared;
				}
				$files[ $file ] = $prepared;
			}
			$grants[] = array(
				'file'     => $file,
				'required' => $target['required'],
				'grant'    => (string) $files[ $file ]['grant'],
			);
		}
		$proof  = self::vwv_mint(
			$row,
			'complete',
			array(
				'outputs' => $outputs,
				'grants'  => $grants,
				'job'     => null,
			),
			array()
		);
		$result = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $receipt, $claim, $proof ) {
				$next = VWV_Delivery::vwv_form_activation( $candidate, $receipt, $claim, $proof );
				return is_wp_error( $next ) ? $next : VWV_Workflows::vwv_form_complete_state( $next, $receipt, $claim, $proof );
			}
		);
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$mail = $result['forms']['receipts'][ $receipt ]['effect']['mail'];
		if ( 'pending' === $mail ) {
			$queued = self::vwv_queue( $receipt, $claim );
			if ( is_wp_error( $queued ) ) {
				return $queued; }
			$mail = $queued['mail'];
		}
		return array(
			'receipt' => $receipt,
			'access'  => 'complete',
			'mail'    => $mail,
		);
	}

	/**
	 * Provides only unexpired same-request facts; native readback remains mandatory.
	 *
	 * @param array  $state Current Admission candidate.
	 * @param array  $receipt Current Forms receipt.
	 * @param array  $effect Current nonexpiring effect.
	 * @param string $handle Opaque request handle.
	 * @param string $phase Requested evidence phase.
	 * @return array|WP_Error Typed evidence after actual bridge verification.
	 */
	public static function vwv_evidence( array $state, array $receipt, array $effect, $handle, $phase ) {
		if ( ! self::vwv_hex( $handle, 64 ) ) {
			return self::vwv_error( 'proof' ); }
		$proof = self::$vwv_proofs[ $handle ] ?? null;
		if ( ! is_array( $proof ) || $proof['phase'] !== $phase || $proof['facts']['expires'] <= time() || $proof['facts']['receipt'] !== $receipt['id'] || $proof['facts']['effect'] !== $effect['id'] || $proof['facts']['fingerprint'] !== $effect['fingerprint'] ) {
			return self::vwv_error( 'proof' );
		}

		if ( 'job' === $phase ) {
			$job = self::vwv_job_record( $state, $receipt );
			if ( is_wp_error( $job ) || null === $job || ( $proof['facts']['job'] ?? null ) !== $job['receipt'] ) {
				return self::vwv_error( 'job' ); }
			$input   = self::vwv_job_input( $receipt );
			$outcome = $proof['facts']['outcome'] ?? '';
			$live    = VWV_Forms::vwv_runtime_candidate(
				$state,
				$receipt['id'],
				$effect['id'],
				'queued' === $outcome ? 'queue' : 'mail_send',
				array(
					'id'      => $job['id'],
					'payload' => $input['payload'],
				)
			);
			if ( is_wp_error( $live ) || ! in_array( $outcome, array( 'queued', 'accepted', 'failed' ), true ) ) {
				return self::vwv_error( 'job' ); }
			return $proof['facts'];
		}
		// Native publication/grant evidence remains mandatory; missing bridges deny.
		if ( ! is_callable( array( 'VWV_Vault', 'vwv_form_evidence' ) ) || ! is_callable( array( 'VWV_Delivery', 'vwv_form_evidence' ) ) ) {
			return self::vwv_error( 'native_bridge' );
		}
		$bytes = VWV_Vault::vwv_form_evidence( $state, $receipt, $proof );
		$links = VWV_Delivery::vwv_form_evidence( $state, $receipt, $proof );
		return true === $bytes && true === $links ? $proof['facts'] : self::vwv_error( 'native_evidence' );
	}

	/**
	 * Exposes a request-owned current operation to the proposed service APIs.
	 *
	 * @param string     $proof Opaque handle.
	 * @param string     $kind import|issue.
	 * @param array|null $state Optional existing candidate; never a browser state.
	 * @return array|WP_Error Current private operation data.
	 */
	public static function vwv_operation_current( $proof, $kind, ?array $state = null ) {
		if ( ! self::vwv_hex( $proof, 64 ) ) {
			return self::vwv_error( 'proof' ); }
		$entry = self::$vwv_proofs[ $proof ] ?? null;
		if ( ! is_array( $entry ) || ! in_array( $kind, array( 'import', 'issue' ), true ) || $entry['facts']['expires'] <= time() || ( 'import' === $kind ? 'reserve' : 'issue' ) !== $entry['phase'] ) {
			return self::vwv_error( 'proof' );
		}
		if ( null !== $state ) {
			return self::vwv_operation_candidate( $proof, $kind, $state );
		}
		$state = VWV_Admission::vwv_read();
		$live  = is_wp_error( $state ) ? $state : VWV_Forms::vwv_runtime_state( $state, $entry['facts']['receipt'], $entry['facts']['effect'], 'effect' );
		if ( is_wp_error( $live ) || $live['receipt']['effect']['fingerprint'] !== $entry['facts']['fingerprint'] ) {
			return self::vwv_error( 'proof' );
		}
		return array(
			'receipt' => $live['receipt'],
			'mapping' => $live['mapping'],
			'sources' => $entry['sources'],
			'facts'   => $entry['facts'],
		);
	}

	/**
	 * Mints bounded process-local evidence; callable only by this genuine bridge.
	 *
	 * @param array  $receipt Native current receipt.
	 * @param string $phase Exact operation phase.
	 * @param array  $facts Actual gathered native facts.
	 * @param array  $sources Private actual source descriptors.
	 * @throws RuntimeException When native preparation or request capacity is unavailable.
	 * @return string Opaque request handle.
	 */
	private static function vwv_mint( array $receipt, $phase, array $facts, array $sources ) {
		if ( in_array( $phase, array( 'reserve', 'issue', 'complete' ), true ) ) {
			$state = VWV_Admission::vwv_read();
			if ( is_wp_error( $state ) || ( $state['forms']['receipts'][ $receipt['id'] ] ?? null ) !== $receipt || true !== VWV_Forms::vwv_runtime_prepare( $state, $receipt['id'], $receipt['effect']['id'] ) ) {
				throw new RuntimeException( 'The current Forms operation could not prepare its native request evidence.' );
			}
		}
		if ( 'job' === $phase ) {
			$state   = VWV_Admission::vwv_read();
			$job     = is_wp_error( $state ) ? $state : self::vwv_job_record( $state, $receipt );
			$input   = self::vwv_job_input( $receipt );
			$outcome = $facts['outcome'] ?? '';
			if ( is_wp_error( $state ) || ( $state['forms']['receipts'][ $receipt['id'] ] ?? null ) !== $receipt || is_wp_error( $job ) || null === $job || ( $facts['job'] ?? null ) !== $job['receipt'] || ! in_array( $outcome, array( 'queued', 'accepted', 'failed' ), true ) || true !== VWV_Forms::vwv_runtime_prepare(
				$state,
				$receipt['id'],
				$receipt['effect']['id'],
				'queued' === $outcome ? 'queue' : 'mail_send',
				array(
					'id'      => $job['id'],
					'payload' => $input['payload'],
				)
			) ) {
				throw new RuntimeException( 'The current Forms job could not prepare its native request evidence.' );
			}
		}
		foreach ( self::$vwv_proofs as $key => $entry ) {
			if ( $entry['facts']['expires'] <= time() ) {
				unset( self::$vwv_proofs[ $key ] ); }
		}
		if ( count( self::$vwv_proofs ) >= 1024 ) {
			throw new RuntimeException( 'The request-local Forms evidence limit was reached.' ); }
		$handle                      = bin2hex( random_bytes( 32 ) );
		$now                         = time();
		self::$vwv_proofs[ $handle ] = array(
			'phase'   => $phase,
			'sources' => $sources,
			'facts'   => array_merge(
				array(
					'schema'      => 1,
					'issued'      => $now,
					'expires'     => $now + 30,
					'receipt'     => $receipt['id'],
					'effect'      => $receipt['effect']['id'],
					'fingerprint' => $receipt['effect']['fingerprint'],
				),
				$facts
			),
		);
		return $handle;
	}

	/**
	 * Rejects malformed identifiers without changing their meaning.
	 *
	 * @param mixed $value Exact identifier.
	 * @param int   $length Required lowercase hexadecimal length.
	 * @return bool
	 */
	private static function vwv_hex( $value, $length ) {
		return is_string( $value ) && 1 === preg_match( '/^[a-f0-9]{' . $length . '}$/D', $value );
	}

	/**
	 * Reports a specific missing integration without claiming provider success.
	 *
	 * @param string $code Private bounded error code.
	 * @return WP_Error
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_forms_' . $code, __( 'The configured form workflow is unavailable until its native protection, access and privacy prerequisites are verified.', 'vaultweave' ) );
	}
	/**
	 * Derives the existing secret-free native job input.
	 *
	 * @since 1.0.0
	 * @param array $row Current receipt.
	 * @return array Canonical payload, deduplication key and registry key.
	 */
	private static function vwv_job_input( array $row ) {
		$payload = array(
			'receipt'  => $row['id'],
			'effect'   => $row['effect']['id'],
			'revision' => $row['revision'],
		);
		$dedup   = 'forms:' . $row['id'] . ':' . $row['effect']['id'] . ':' . $row['revision'];
		return array(
			'payload' => $payload,
			'dedup'   => $dedup,
			'key'     => hash( 'sha256', 'form_link_email:' . $dedup ),
		);
	}

	/**
	 * Reads one exact native job without inventing a receipt from a post ID.
	 *
	 * @since 1.0.0
	 * @param array $state Current registry candidate.
	 * @param array $row Current Forms receipt.
	 * @param bool  $orphan Inspect an exact unmapped native post.
	 * @return array|null|WP_Error Native identity or observed absence.
	 */
	private static function vwv_job_record( array $state, array $row, $orphan = false ) {
		$input = self::vwv_job_input( $row );
		if ( array_key_exists( 'jobs', $state ) && ! is_array( $state['jobs'] ) ) {
			return self::vwv_error( 'job_record' ); }
		$id = $state['jobs'][ $input['key'] ] ?? null;
		if ( null === $id && $orphan ) {
			$ids = get_posts(
				array(
					'post_type'        => 'vwv_job',
					'post_status'      => 'private',
					'name'             => $input['key'],
					'posts_per_page'   => 2,
					'fields'           => 'ids',
					'no_found_rows'    => true,
					'suppress_filters' => true,
				)
			);
			if ( ! is_array( $ids ) || count( $ids ) > 1 ) {
				return self::vwv_error( 'job_ambiguous' ); }
			$id = $ids ? (int) $ids[0] : null;
		}
		if ( null === $id ) {
			return null; }
		$post = is_int( $id ) && $id > 0 ? get_post( $id ) : null;
		if ( ! $post || 'vwv_job' !== $post->post_type || 'private' !== $post->post_status || $input['key'] !== $post->post_name ) {
			return self::vwv_error( 'job_record' ); }
		wp_cache_delete( $id, 'post_meta' );
		$rows = get_post_meta( $id, '_vwv_job', false );
		$job  = 1 === count( $rows ) ? $rows[0] : null;
		if ( ! is_array( $job ) || ( $job['type'] ?? null ) !== 'form_link_email' || ( $job['payload'] ?? null ) !== $input['payload'] || ( $job['key'] ?? null ) !== $input['key'] || ! is_int( $job['attempts'] ?? null ) || $job['attempts'] < 0 || ! is_int( $job['due'] ?? null ) || ! in_array( $job['status'] ?? '', array( 'pending', 'running', 'blocked', 'complete', 'error', 'uncertain' ), true ) ) {
			return self::vwv_error( 'job_record' ); }
		return array(
			'id'      => $id,
			'job'     => $job,
			'receipt' => array(
				'id'             => $id,
				'key'            => $input['key'],
				'payload_digest' => hash( 'sha256', wp_json_encode( $input['payload'] ) ),
			),
		);
	}

	/**
	 * Registers or reconciles only a completed receipt's one native mail job.
	 *
	 * @since 1.0.0
	 * @param string $receipt Exact existing receipt.
	 * @param string $claim Exact existing effect.
	 * @return array|WP_Error Queued status, without claiming mail acceptance.
	 */
	public static function vwv_queue( $receipt, $claim ) {
		$state = VWV_Admission::vwv_read();
		$live  = is_wp_error( $state ) ? $state : VWV_Forms::vwv_runtime_state( $state, $receipt, $claim, 'queue' );
		if ( is_wp_error( $live ) ) {
			return $live; }
		$row   = $live['receipt'];
		$input = self::vwv_job_input( $row );
		$found = self::vwv_job_record( $state, $row, true );
		if ( is_wp_error( $found ) ) {
			return $found; }
		if ( null !== $found && ! isset( $state['jobs'][ $input['key'] ] ) ) {
			if ( 'pending' !== $found['job']['status'] || 0 !== $found['job']['attempts'] || isset( $found['job']['claim'] ) || isset( $found['job']['phase'] ) ) {
				return self::vwv_error( 'job_uncertain' ); }
			$prepared = VWV_Forms::vwv_runtime_prepare( $state, $receipt, $claim, 'queue' );
			if ( true !== $prepared ) {
				return $prepared;
			}
			$state = VWV_Admission::vwv_change(
				static function ( $candidate ) use ( $receipt, $claim, $input, $found ) {
					$current = VWV_Forms::vwv_runtime_candidate( $candidate, $receipt, $claim, 'queue' );
					$native  = is_wp_error( $current ) ? $current : self::vwv_job_record( $candidate, $current['receipt'], true );
					if ( is_wp_error( $native ) || null === $native || $native !== $found || ( isset( $candidate['jobs'][ $input['key'] ] ) && $candidate['jobs'][ $input['key'] ] !== $found['id'] ) ) {
						return self::vwv_error( 'job_race' ); }
					$candidate['jobs'][ $input['key'] ] = $found['id'];
					return $candidate;
				}
			);
			if ( is_wp_error( $state ) ) {
				return $state; }
		}
		if ( null === $found ) {
			$id = VWV_Store::vwv_job( 'form_link_email', $input['payload'], $input['dedup'] );
			if ( is_wp_error( $id ) ) {
				return $id; }
		}
		$state = VWV_Admission::vwv_read();
		$found = is_wp_error( $state ) ? $state : self::vwv_job_record( $state, $row );
		if ( is_wp_error( $found ) || null === $found || ! in_array( $found['job']['status'], array( 'pending', 'running', 'blocked' ), true ) ) {
			return self::vwv_error( 'job_uncertain' ); }
		$proof = self::vwv_mint(
			$row,
			'job',
			array(
				'job'     => $found['receipt'],
				'outcome' => 'queued',
			),
			array()
		);
		$saved = VWV_Admission::vwv_change(
			static function ( $candidate ) use ( $receipt, $claim, $proof ) {
				return VWV_Forms::vwv_job_state( $candidate, $receipt, $claim, $proof );
			}
		);
		return is_wp_error( $saved ) ? $saved : array(
			'receipt' => $receipt,
			'mail'    => 'queued',
			'job'     => $found['id'],
		);
	}

	/**
	 * Validates a fixed secret context.
	 *
	 * @since 1.0.0
	 * @param array $binding Actual grant and operation facts.
	 * @return string|WP_Error Stable context digest.
	 */
	private static function vwv_token_binding( array $binding ) {
		$keys = array( 'receipt', 'effect', 'revision', 'operation', 'grant', 'file', 'user', 'mode', 'starts', 'expires', 'max_uses', 'password_id', 'token_digest' );
		if ( count( $binding ) !== count( $keys ) || array_diff( array_keys( $binding ), $keys ) || ! self::vwv_hex( $binding['receipt'] ?? null, 64 ) || ! self::vwv_hex( $binding['effect'] ?? null, 32 ) || ! self::vwv_hex( $binding['revision'] ?? null, 32 ) || ! self::vwv_hex( $binding['operation'] ?? null, 32 ) || ! self::vwv_hex( $binding['token_digest'] ?? null, 64 ) || ! in_array( $binding['mode'] ?? '', array( 'bearer', 'recipient' ), true ) || ! is_string( $binding['password_id'] ?? null ) || ( '' !== $binding['password_id'] && ! preg_match( '/^[a-z0-9][a-z0-9_-]{0,127}$/D', $binding['password_id'] ) ) ) {
			return self::vwv_error( 'secret' ); }
		foreach ( array( 'grant', 'file', 'user', 'starts', 'expires', 'max_uses' ) as $field ) {
			if ( ! is_int( $binding[ $field ] ?? null ) || $binding[ $field ] < ( in_array( $field, array( 'grant', 'file' ), true ) ? 1 : 0 ) ) {
				return self::vwv_error( 'secret' ); }
		}
		if ( 'recipient' === $binding['mode'] && ! $binding['user'] ) {
			return self::vwv_error( 'secret' ); }
		$ordered = array();
		foreach ( $keys as $key ) {
			$ordered[ $key ] = $binding[ $key ]; }
		return hash( 'sha256', wp_json_encode( $ordered ) );
	}

	/**
	 * Wraps a genuine issued token for its sole existing grant receipt.
	 *
	 * @since 1.0.0
	 * @param string $token Newly generated native token.
	 * @param array  $binding Fixed native grant context.
	 * @return string|WP_Error Authenticated private envelope.
	 */
	public static function vwv_seal_token( $token, array $binding ) {
		$valid = self::vwv_token_binding( $binding );
		if ( is_wp_error( $valid ) || ! self::vwv_hex( $token, 64 ) || ! hash_equals( $binding['token_digest'], hash( 'sha256', $token ) ) || ! function_exists( 'sodium_crypto_secretbox' ) ) {
			return self::vwv_error( 'secret' ); }
		$key   = hash_hmac( 'sha256', 'vaultweave-forms-link-receipt-v1', wp_salt( 'auth' ), true );
		$nonce = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$plain = wp_json_encode(
			array(
				'token'   => $token,
				'binding' => $valid,
			)
		);
		$box   = bin2hex( $nonce . sodium_crypto_secretbox( $plain, $nonce, $key ) );
		sodium_memzero( $key );
		sodium_memzero( $plain );
		return $box;
	}

	/**
	 * Opens only an existing current grant's operation-bound wrapped secret.
	 *
	 * @since 1.0.0
	 * @param array $state Current Admission state.
	 * @param array $row Completed receipt.
	 * @param array $link Exact native file/requirement/grant selection.
	 * @return array|WP_Error Private link without a native source path.
	 */
	private static function vwv_link( array $state, array $row, array $link ) {
		$id    = $link['grant'] ?? '';
		$grant = $state['grants'][ $id ] ?? null;
		$forms = is_array( $grant ) ? ( $grant['forms'] ?? null ) : null;
		$file  = $link['file'] ?? 0;
		if ( ! is_string( $id ) || ! preg_match( '/^[1-9][0-9]{0,14}$/D', $id ) || ! is_array( $forms ) || count( $forms ) !== 6 || array_diff( array_keys( $forms ), array( 'receipt', 'effect', 'revision', 'operation', 'fingerprint', 'secret' ) ) || ( $forms['receipt'] ?? null ) !== $row['id'] || ( $forms['effect'] ?? null ) !== $row['effect']['id'] || ( $forms['revision'] ?? null ) !== $row['revision'] || ! self::vwv_hex( $forms['operation'] ?? null, 32 ) || ( $grant['file'] ?? null ) !== $file || ( $grant['user'] ?? null ) !== $row['user'] || false !== ( $grant['revoked'] ?? null ) || ! is_int( $grant['starts'] ?? null ) || $grant['starts'] > time() || ! is_int( $grant['expires'] ?? null ) || $grant['expires'] <= time() || ! is_int( $grant['max_uses'] ?? null ) || $grant['max_uses'] < 0 || ( $grant['max_uses'] && ( $state['usage']['scopes'][ 'link:' . $id ]['count'] ?? 0 ) >= $grant['max_uses'] ) ) {
			return self::vwv_error( 'link' ); }
		$operation = substr( hash( 'sha256', 'forms-grant:' . $row['id'] . ':' . $row['effect']['id'] . ':' . $file ), 0, 32 );
		$stable    = array_intersect_key( $grant, array_flip( array( 'file', 'user', 'mode', 'token_digest', 'revoked', 'starts', 'expires', 'max_uses', 'password_id' ) ) );
		if ( $forms['operation'] !== $operation || ! self::vwv_hex( $forms['fingerprint'] ?? null, 64 ) || ! hash_equals( $forms['fingerprint'], hash( 'sha256', wp_json_encode( $stable ) ) ) ) {
			return self::vwv_error( 'link' ); }
		$binding = array_merge(
			array(
				'receipt'   => $row['id'],
				'effect'    => $row['effect']['id'],
				'revision'  => $row['revision'],
				'operation' => $operation,
				'grant'     => (int) $id,
			),
			array_intersect_key( $grant, array_flip( array( 'file', 'user', 'mode', 'starts', 'expires', 'max_uses', 'password_id', 'token_digest' ) ) )
		);
		$digest  = self::vwv_token_binding( $binding );
		$box     = $forms['secret'] ?? null;
		if ( is_wp_error( $digest ) || ! is_string( $box ) || strlen( $box ) < 82 || strlen( $box ) > 2048 || 0 !== strlen( $box ) % 2 || ! ctype_xdigit( $box ) || ! function_exists( 'sodium_crypto_secretbox_open' ) ) {
			return self::vwv_error( 'secret' ); }
		$bytes = hex2bin( $box );
		$key   = hash_hmac( 'sha256', 'vaultweave-forms-link-receipt-v1', wp_salt( 'auth' ), true );
		$plain = sodium_crypto_secretbox_open( substr( $bytes, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), substr( $bytes, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), $key );
		sodium_memzero( $key );
		$data = is_string( $plain ) ? json_decode( $plain, true ) : null;
		if ( is_string( $plain ) ) {
			sodium_memzero( $plain ); }
		if ( ! is_array( $data ) || count( $data ) !== 2 || ! self::vwv_hex( $data['token'] ?? null, 64 ) || ! is_string( $data['binding'] ?? null ) || ! hash_equals( $digest, $data['binding'] ) || ! hash_equals( $grant['token_digest'], hash( 'sha256', $data['token'] ) ) ) {
			return self::vwv_error( 'secret' ); }
		$url = VWV_Delivery::vwv_url(
			$file,
			array(
				'grant' => (int) $id,
				'token' => $data['token'],
			)
		);
		if ( ! is_string( $url ) || '' === $url || strlen( $url ) > 4096 ) {
			return self::vwv_error( 'link' ); }
		$dto = VWV_Policy::vwv_public_record( $file, $row['user'] );
		return array(
			'file'  => $file,
			'grant' => $id,
			'url'   => $url,
			'label' => is_array( $dto ) && is_string( $dto['title'] ?? null ) ? $dto['title'] : __( 'Protected file', 'vaultweave' ),
		);
	}

	/**
	 * Collects all links, deduplicating exact file grants without dropping failures.
	 *
	 * @since 1.0.0
	 * @param array $state Current state.
	 * @param array $row Completed receipt.
	 * @return array|WP_Error All current links or one explicit failure.
	 */
	private static function vwv_links( array $state, array $row ) {
		$links = array();
		foreach ( $row['effect']['links'] as $link ) {
			$key = $link['file'] . ':' . $link['grant'];
			if ( isset( $links[ $key ] ) ) {
				continue; }
			$current = self::vwv_link( $state, $row, $link );
			if ( is_wp_error( $current ) ) {
				return $current; }
			$links[ $key ] = $current;
			if ( count( $links ) > 200 ) {
				return self::vwv_error( 'capacity' ); }
		}
		return array_values( $links );
	}

	/**
	 * Resolves mail only under actual native preparation or executing identity.
	 *
	 * @since 1.0.0
	 * @param array $payload Canonical receipt/effect/revision payload.
	 * @param int   $id Actual native job.
	 * @param bool  $sending Require current native effect execution.
	 * @return array|WP_Error Private request-local mail model.
	 */
	public static function vwv_mail_payload( array $payload, $id, $sending = false ) {
		if ( count( $payload ) !== 3 || ! self::vwv_hex( $payload['receipt'] ?? null, 64 ) || ! self::vwv_hex( $payload['effect'] ?? null, 32 ) || ! self::vwv_hex( $payload['revision'] ?? null, 32 ) || ! is_int( $id ) || $id < 1 || ! is_bool( $sending ) ) {
			return self::vwv_error( 'mail' ); }
		$state = VWV_Admission::vwv_read();
		$live  = is_wp_error( $state ) ? $state : VWV_Forms::vwv_runtime_state(
			$state,
			$payload['receipt'],
			$payload['effect'],
			$sending ? 'mail_send' : 'mail_prepare',
			array(
				'id'      => $id,
				'payload' => $payload,
			)
		);
		if ( is_wp_error( $live ) || $live['receipt']['revision'] !== $payload['revision'] || ( null !== $live['receipt']['effect']['job'] && $live['receipt']['effect']['job']['id'] !== $id ) ) {
			return self::vwv_error( 'mail' ); }
		$links = self::vwv_links( $state, $live['receipt'] );
		if ( is_wp_error( $links ) || ! $links ) {
			return self::vwv_error( 'mail' ); }
		$model = array(
			'recipient' => $live['receipt']['destination'],
			'links'     => $links,
			'receipt'   => $payload['receipt'],
			'binding'   => hash( 'sha256', wp_json_encode( array( $payload, $live['epoch'], $live['mapping'], $live['receipt']['destination'], $links ) ) ),
		);
		if ( strlen( wp_json_encode( $model ) ) > 131072 ) {
			return self::vwv_error( 'capacity' );
		}
		if ( $sending ) {
			$observed = self::vwv_mail_observe( $state, $live['receipt'], $payload, $id, $model );
			if ( true !== $observed ) {
				return $observed;
			}
		}
		return $model;
	}

	/**
	 * Acknowledges actual accepted transport under its exact still-current worker.
	 *
	 * @since 1.0.0
	 * @param array $payload Native job payload.
	 * @param int   $id Native executing job ID.
	 * @param array $prepared Actually sent private model.
	 * @param bool  $accepted Actual wp_mail result supplied by the native sender.
	 * @return true|WP_Error Durable acknowledgement, never inbox delivery.
	 */
	public static function vwv_mail_ack( array $payload, $id, array $prepared, $accepted = true ) {
		try {
			if ( null === self::$vwv_mail_observation || ! is_bool( $accepted ) || ! VWV_Jobs::vwv_is_executing_identity( 'form_link_email', $id, $payload ) || self::vwv_mail_payload( $payload, $id, true ) !== $prepared ) {
				return self::vwv_error( 'mail_race' ); }
			$state = VWV_Admission::vwv_read();
			$row   = is_wp_error( $state ) ? null : ( $state['forms']['receipts'][ $payload['receipt'] ] ?? null );
			$job   = is_array( $row ) ? self::vwv_job_record( $state, $row ) : self::vwv_error( 'job' );
			if ( is_wp_error( $job ) || null === $job ) {
				return self::vwv_error( 'job' ); }
			$records = self::vwv_mail_records( $row );
			if ( is_wp_error( $records ) ) {
				return $records;
			}
			$proof = self::vwv_mint(
				$row,
				'job',
				array(
					'job'     => $job['receipt'],
					'outcome' => $accepted ? 'accepted' : 'failed',
				),
				array()
			);
			$saved = VWV_Admission::vwv_change(
				static function ( $candidate ) use ( $payload, $id, $state, $row, $records, $proof ) {
					if ( $candidate !== $state || self::vwv_mail_records( $row ) !== $records ) {
						return self::vwv_error( 'mail_race' );
					}
					$current = VWV_Forms::vwv_runtime_candidate(
						$candidate,
						$payload['receipt'],
						$payload['effect'],
						'mail_send',
						array(
							'id'      => $id,
							'payload' => $payload,
						)
					);
					if ( is_wp_error( $current ) ) {
						return $current; }
					return VWV_Forms::vwv_job_state( $candidate, $payload['receipt'], $payload['effect'], $proof );
				}
			);
			return is_wp_error( $saved ) ? $saved : true;
		} finally {
			self::$vwv_mail_observation = null;
		}
	}

	/**
	 * Reads recovery evidence without repeating publication, issuance or mail.
	 *
	 * @since 1.0.0
	 * @param string $receipt Existing receipt.
	 * @param string $claim Nonexpiring effect.
	 * @return array|WP_Error Pathless observations, with unknown effects preserved.
	 */
	public static function vwv_reconcile( $receipt, $claim ) {
		$state = VWV_Admission::vwv_read();
		$live  = is_wp_error( $state ) ? $state : VWV_Forms::vwv_runtime_state( $state, $receipt, $claim, 'reconcile' );
		if ( is_wp_error( $live ) ) {
			return $live; }
		$row    = $live['receipt'];
		$result = array(
			'receipt' => $receipt,
			'status'  => $row['status'],
			'mail'    => $row['effect']['mail'],
			'items'   => array(),
			'job'     => null,
		);
		foreach ( $row['effect']['items'] as $item ) {
			$binding           = array(
				'receipt'   => $receipt,
				'effect'    => $claim,
				'item'      => $item['item'],
				'operation' => $item['operation'],
			);
			$found             = is_callable( array( 'VWV_Vault', 'vwv_form_publication' ) ) ? VWV_Vault::vwv_form_publication( $binding ) : self::vwv_error( 'publication_bridge' );
			$result['items'][] = array(
				'item'      => $item['item'],
				'operation' => $item['operation'],
				'state'     => is_wp_error( $found ) ? 'unproved' : 'observed',
				'error'     => is_wp_error( $found ) ? $found->get_error_code() : '',
			);
		}
		$job           = self::vwv_job_record( $state, $row, true );
		$result['job'] = is_wp_error( $job ) ? array(
			'state' => 'uncertain',
			'error' => $job->get_error_code(),
		) : ( null === $job ? null : array(
			'id'    => $job['id'],
			'state' => $job['job']['status'],
		) );
		return $result;
	}

	/**
	 * Resolves only the original actual subject's current private receipt result.
	 *
	 * @since 1.0.0
	 * @param string $receipt Existing receipt.
	 * @param string $claim Existing effect.
	 * @return array|WP_Error Safe result and deliberately scoped current links.
	 */
	public static function vwv_result( $receipt, $claim ) {
		$state = VWV_Admission::vwv_read();
		$live  = is_wp_error( $state ) ? $state : VWV_Forms::vwv_runtime_state( $state, $receipt, $claim, 'result' );
		if ( is_wp_error( $live ) ) {
			return $live; }
		if ( 'complete' !== $live['receipt']['status'] ) {
			return array(
				'receipt' => $receipt,
				'status'  => $live['receipt']['status'],
				'mail'    => $live['receipt']['effect']['mail'],
				'links'   => array(),
				'outputs' => count(
					array_filter(
						$live['receipt']['effect']['items'],
						static function ( $item ) {
							return 'published' === ( $item['status'] ?? null );
						}
					)
				),
			);
		}
		$links = self::vwv_links( $state, $live['receipt'] );
		if ( is_wp_error( $links ) ) {
			return $links; }
		return array(
			'receipt' => $receipt,
			'status'  => 'complete',
			'mail'    => $live['receipt']['effect']['mail'],
			'links'   => $links,
			'outputs' => count( $live['receipt']['effect']['items'] ),
		);
	}

	/**
	 * Finds bounded existing results for only the actual current form subject.
	 *
	 * @since 1.0.0
	 * @param string $adapter Configured provider.
	 * @param int    $form Native form.
	 * @return array|WP_Error Existing original-subject results only.
	 */
	public static function vwv_recent( $adapter, $form ) {
		if ( ! is_string( $adapter ) || ! isset( VWV_Forms::vwv_hooks()[ $adapter ] ) || ! is_int( $form ) || $form < 1 ) {
			return self::vwv_error( 'result' ); }
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) || ! is_array( $state['forms']['receipts'] ?? array() ) || count( $state['forms']['receipts'] ) > 1000 ) {
			return self::vwv_error( 'result' ); }
		$user    = get_current_user_id();
		$subject = $user > 0 ? VWV_Forms::vwv_account_subject( $user ) : null;
		if ( 0 === $user ) {
			$continuity = is_callable( array( 'VWV_Forms_UI', 'vwv_continuity' ) ) ? VWV_Forms_UI::vwv_continuity( $adapter, $form ) : null;
			if ( ! self::vwv_hex( $continuity, 64 ) ) {
				return self::vwv_error( 'subject' ); }
			$subject = hash_hmac( 'sha256', 'forms-guest:' . $continuity, wp_salt( 'auth' ) );
		}
		$inventory = VWV_Forms::vwv_inventory( $state, $subject );
		if ( is_wp_error( $inventory ) || null !== ( $state['reports']['privacy_work']['lease'] ?? null ) ) {
			return self::vwv_error( 'privacy' ); }
		$results = array();
		foreach ( $state['forms']['receipts'] as $row ) {
			if ( ! is_array( $row ) || ( $row['adapter'] ?? null ) !== $adapter || ( $row['form'] ?? null ) !== $form || ! self::vwv_hex( $row['effect']['id'] ?? null, 32 ) ) {
				continue; }
			$current = VWV_Forms::vwv_runtime_state( $state, $row['id'], $row['effect']['id'], 'result' );
			if ( is_wp_error( $current ) ) {
				if ( in_array( $current->get_error_code(), array( 'vwv_forms_state', 'vwv_forms_capacity', 'vwv_forms_privacy' ), true ) ) {
					return $current; }
				continue;
			}
			$value = self::vwv_result( $row['id'], $row['effect']['id'] );
			if ( is_wp_error( $value ) ) {
				return $value; }
			$results[] = $value;
			if ( count( $results ) > 20 ) {
				return self::vwv_error( 'capacity' ); }
		}
		return $results;
	}


	/**
	 * Reads a genuine phase-bound operation with prepared pure Forms validation.
	 *
	 * A complete handle exposes activation preconditions, not an activated grant
	 * certificate. The actual finalizer still requires full complete evidence.
	 *
	 * @since 1.0.0
	 * @param string $handle Actual private request-local proof handle.
	 * @param string $kind Exactly import, issue or complete.
	 * @param array  $state Actual current metadata CAS candidate.
	 * @return array|WP_Error Existing receipt, mapping, sources and facts context.
	 */
	public static function vwv_operation_candidate( string $handle, string $kind, array $state ) {
		if ( ! self::vwv_hex( $handle, 64 ) ) {
			return self::vwv_error( 'proof' );
		}
		$entry  = self::$vwv_proofs[ $handle ] ?? null;
		$phases = array(
			'import'   => 'reserve',
			'issue'    => 'issue',
			'complete' => 'complete',
		);
		if ( ! isset( $phases[ $kind ] ) || ! is_array( $entry ) || $entry['phase'] !== $phases[ $kind ] || ! is_int( $entry['facts']['issued'] ?? null ) || ! is_int( $entry['facts']['expires'] ?? null ) || $entry['facts']['issued'] > time() || $entry['facts']['issued'] < time() - 30 || $entry['facts']['expires'] <= time() || $entry['facts']['expires'] > $entry['facts']['issued'] + 30 ) {
			return self::vwv_error( 'proof' );
		}
		$live = VWV_Forms::vwv_runtime_candidate( $state, $entry['facts']['receipt'], $entry['facts']['effect'], 'effect' );
		if ( is_wp_error( $live ) || $live['receipt']['effect']['fingerprint'] !== $entry['facts']['fingerprint'] ) {
			return self::vwv_error( 'proof' );
		}
		return array(
			'receipt' => $live['receipt'],
			'mapping' => $live['mapping'],
			'sources' => $entry['sources'],
			'facts'   => $entry['facts'],
		);
	}

	/**
	 * Observes current native file records for an already validated mail model.
	 *
	 * @since 1.0.0
	 * @param array $row Existing complete Forms receipt.
	 * @return array|WP_Error Bounded exact native records; no authorization cache.
	 */
	private static function vwv_mail_records( array $row ) {
		$links = $row['effect']['links'] ?? null;
		if ( ! is_array( $links ) || count( $links ) > 200 ) {
			return self::vwv_error( 'mail_race' );
		}
		$records = array();
		foreach ( $links as $link ) {
			$file = $link['file'] ?? null;
			if ( ! is_int( $file ) || $file < 1 ) {
				return self::vwv_error( 'mail_race' );
			}
			$record = VWV_Store::vwv_record( $file );
			if ( ! is_array( $record ) ) {
				return self::vwv_error( 'mail_race' );
			}
			$records[ $file ] = $record;
		}
		return $records;
	}

	/**
	 * Pins the first real sending model and current native records across transport.
	 *
	 * @since 1.0.0
	 * @param array $state Exact original Admission input.
	 * @param array $row Current complete Forms receipt.
	 * @param array $payload Exact immutable native job payload.
	 * @param int   $id Actual claimed job ID.
	 * @param array $model Exact private model to send, without added public fields.
	 * @return true|WP_Error Whether this same request still observes those facts.
	 */
	private static function vwv_mail_observe( array $state, array $row, array $payload, $id, array $model ) {
		$clock   = hrtime( true );
		$session = wp_get_session_token();
		$cookies = $_COOKIE;
		$records = self::vwv_mail_records( $row );
		$job     = self::vwv_job_record( $state, $row );
		if ( ! is_int( $clock ) || ! is_string( $session ) || ! is_array( $cookies ) || count( $cookies ) > 256 || ! VWV_Jobs::vwv_is_executing_identity( 'form_link_email', $id, $payload ) || is_wp_error( $records ) || is_wp_error( $job ) || null === $job || $job['id'] !== $id ) {
			return self::vwv_error( 'mail_race' );
		}
		foreach ( $cookies as $name => $value ) {
			if ( ! is_string( $name ) || ! is_string( $value ) ) {
				return self::vwv_error( 'mail_race' );
			}
		}
		ksort( $cookies, SORT_STRING );
		$encoded = maybe_serialize( $cookies );
		if ( strlen( $encoded ) > 65536 ) {
			return self::vwv_error( 'mail_race' );
		}
		$observation = array(
			'state'   => $state,
			'job'     => $job,
			'model'   => $model,
			'records' => $records,
			'user'    => get_current_user_id(),
			'session' => hash( 'sha256', $session ),
			'cookies' => hash( 'sha256', $encoded ),
		);
		if ( null !== self::$vwv_mail_observation && self::$vwv_mail_observation['job']['id'] !== $id ) {
			$previous = self::$vwv_mail_observation['job'];
			$terminal = VWV_Jobs::vwv_status( $previous['id'], 'form_link_email', $previous['job']['payload'] );
			if ( is_wp_error( $terminal ) || ! in_array( $terminal['status'], array( 'complete', 'error', 'uncertain' ), true ) ) {
				return self::vwv_error( 'mail_race' );
			}
			// Retire only local evidence for a different terminal job, never its durable result.
			self::$vwv_mail_observation = null;
		}
		if ( null !== self::$vwv_mail_observation ) {
			$previous = self::$vwv_mail_observation;
			unset( $previous['deadline'], $previous['expires'] );
			return self::$vwv_mail_observation['deadline'] > $clock && self::$vwv_mail_observation['expires'] > time() && $previous === $observation ? true : self::vwv_error( 'mail_race' );
		}
		if ( true !== VWV_Forms::vwv_runtime_prepare(
			$state,
			$row['id'],
			$row['effect']['id'],
			'mail_send',
			array(
				'id'      => $id,
				'payload' => $payload,
			)
		) || VWV_Admission::vwv_read() !== $state || self::vwv_mail_records( $row ) !== $records || self::vwv_job_record( $state, $row ) !== $job ) {
			return self::vwv_error( 'mail_race' );
		}
		$observation['deadline']    = $clock + 30000000000;
		$observation['expires']     = time() + 30;
		self::$vwv_mail_observation = $observation;
		return true;
	}

	/**
	 * Projects all exact current links only inside the genuine mail-send job.
	 *
	 * @since 1.0.0
	 * @param array $payload Original native receipt, effect and revision.
	 * @param int   $id Actual claimed native job ID.
	 * @param array $current Exact current private sending model.
	 * @return array|WP_Error Private recipient and ordered native file parts.
	 */
	public static function vwv_template_mail_subject( array $payload, int $id, array $current ) {
		$fresh = self::vwv_mail_payload( $payload, $id, true );
		if ( is_wp_error( $fresh ) || $fresh !== $current || ! is_email( $fresh['recipient'] ?? '' ) || count( $fresh['links'] ) > 200 ) {
			return self::vwv_error( 'mail' );
		}
		$state = VWV_Admission::vwv_read();
		$row   = is_wp_error( $state ) ? null : ( $state['forms']['receipts'][ $payload['receipt'] ] ?? null );
		$user  = is_array( $row ) ? ( $row['user'] ?? null ) : null;
		if ( ! is_int( $user ) || $user < 0 || ( $user && ! get_userdata( $user ) ) ) {
			return self::vwv_error( 'mail' );
		}
		$parts = array();
		foreach ( $fresh['links'] as $link ) {
			$file = $link['file'] ?? null;
			if ( ! is_int( $file ) || $file < 1 || 'vwv_file' !== get_post_type( $file ) || is_wp_error( VWV_Store::vwv_record( $file ) ) || ! is_string( $link['url'] ?? null ) || '' === $link['url'] || ! is_string( $link['label'] ?? null ) ) {
				return self::vwv_error( 'mail' );
			}
			$parts[] = array(
				'file'    => $file,
				'user'    => $user,
				'url'     => $link['url'],
				'message' => $link['label'],
			);
		}
		if ( self::vwv_mail_payload( $payload, $id, true ) !== $fresh ) {
			return self::vwv_error( 'mail' );
		}
		return array(
			'recipient' => $fresh['recipient'],
			'parts'     => $parts,
		);
	}
}
