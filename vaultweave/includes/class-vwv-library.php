<?php
/**
 * Recoverable immutable file versions and library lifecycle.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Preserves stable file identity while publishing verified private generations.
 *
 * @since 1.0.0
 */
final class VWV_Library {

	/**
	 * Connects the owned file editor to the actual version lifecycle.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		add_action( 'vwv_admin_file_library', array( __CLASS__, 'vwv_controls' ) );
	}

	/**
	 * Opens a nonce-protected lifecycle form for the current editor.
	 *
	 * @since 1.0.0
	 * @param string $operation Explicit lifecycle operation.
	 * @param int    $id Current file identifier.
	 * @param bool   $upload Optional. Whether multipart upload is needed. Default false.
	 * @return void
	 */
	private static function vwv_form( $operation, $id, $upload = false ) {
		echo '<form class="vwv-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"' . ( $upload ? ' enctype="multipart/form-data"' : '' ) . '><input type="hidden" name="action" value="vwv_action"><input type="hidden" name="vwv_operation" value="' . esc_attr( $operation ) . '"><input type="hidden" name="vwv_return" value="files"><input type="hidden" name="vwv_id" value="' . esc_attr( $id ) . '">';
		wp_nonce_field( 'vwv_' . $operation );
	}

	/**
	 * Renders real replacement, recovery, checkout and retained-history controls.
	 *
	 * @since 1.0.0
	 * @param int $id File selected by the existing owner-authorized editor.
	 * @return void
	 */
	public static function vwv_controls( $id ) {
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) || ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || get_current_user_id() !== $record['owner'] ) ) ) {
			return;
		}
		$allowed = self::vwv_editable( $record );
		$lock    = $record['checkout'] ?? array();
		echo '<section class="vwv-panel" id="vwv-version-history"><h3>' . esc_html__( 'Version history', 'vaultweave' ) . '</h3><p class="vwv-help">' . esc_html__( 'Replace bytes while keeping this file URL and access rules. Retained versions use the same current access checks.', 'vaultweave' ) . '</p>';
		if ( is_wp_error( $allowed ) ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html( $allowed->get_error_message() ) . '</p>';
		}
		if ( is_array( $lock ) && is_int( $lock['actor'] ?? null ) && is_int( $lock['expires'] ?? null ) && $lock['expires'] > time() ) {
			$editor = get_userdata( $lock['actor'] );
			/* translators: 1: editor display name, 2: checkout expiry. */
			echo '<p>' . esc_html( sprintf( __( 'Checked out by %1$s until %2$s.', 'vaultweave' ), $editor ? $editor->display_name : __( 'a previous user', 'vaultweave' ), wp_date( 'Y-m-d H:i T', $lock['expires'] ) ) ) . '</p>';
			if ( get_current_user_id() === $lock['actor'] || current_user_can( 'manage_vwv' ) ) {
				self::vwv_form( 'release_checkout', $id );
				echo '<input type="hidden" name="vwv_force" value="' . esc_attr( get_current_user_id() === $lock['actor'] ? '0' : '1' ) . '"><button class="vwv-button vwv-button-secondary" type="submit">' . esc_html__( 'Release checkout', 'vaultweave' ) . '</button></form>';
			}
		} elseif ( ! is_wp_error( $allowed ) ) {
			self::vwv_form( 'checkout', $id );
			echo '<button class="vwv-button vwv-button-secondary" type="submit">' . esc_html__( 'Check out for one hour', 'vaultweave' ) . '</button></form>';
		}
		$pending = $record['integration']['version_pending']['version'] ?? null;
		if ( 'updating' === ( $record['status'] ?? '' ) ) {
			echo '<p class="vwv-notice vwv-notice-warning">' . esc_html__( 'A replacement is waiting for recovery. Downloads remain unavailable until its private bytes and source cleanup are verified.', 'vaultweave' ) . '</p>';
			if ( ! is_wp_error( $allowed ) && is_string( $pending ) && preg_match( '/^[a-f0-9]{24}$/D', $pending ) ) {
				self::vwv_form( 'finish_version', $id );
				echo '<input type="hidden" name="vwv_version" value="' . esc_attr( $pending ) . '"><button class="vwv-button" type="submit">' . esc_html__( 'Resume replacement', 'vaultweave' ) . '</button></form>';
			}
		} elseif ( 'protected' === ( $record['status'] ?? '' ) && ! is_wp_error( $allowed ) && ( current_user_can( 'manage_vwv' ) || current_user_can( 'upload_vwv' ) ) ) {
			self::vwv_form( 'replace_version', $id, true );
			echo '<input type="hidden" name="vwv_expected" value="' . esc_attr( $record['current'] ) . '"><div class="vwv-field"><label for="vwv-replacement">' . esc_html__( 'Replacement file', 'vaultweave' ) . '</label><div class="vwv-control"><input id="vwv-replacement" name="vwv_upload" type="file" required></div></div><div class="vwv-field"><label for="vwv-release-notes">' . esc_html__( 'Release notes', 'vaultweave' ) . '</label><div class="vwv-control"><textarea id="vwv-release-notes" name="vwv_notes" maxlength="4000" rows="3"></textarea></div></div><button class="vwv-button" type="submit">' . esc_html__( 'Replace file', 'vaultweave' ) . '</button></form>';
		}
		echo '<div class="vwv-table-region"><table class="vwv-table"><caption class="screen-reader-text">' . esc_html__( 'Retained protected versions', 'vaultweave' ) . '</caption><thead><tr><th scope="col">' . esc_html__( 'Created', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Release notes', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Files', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Actions', 'vaultweave' ) . '</th></tr></thead><tbody>';
		foreach ( is_array( $record['versions'] ?? null ) ? array_reverse( $record['versions'], true ) : array() as $version => $entry ) {
			if ( ! is_string( $version ) || ! preg_match( '/^[a-f0-9]{24}$/D', $version ) || ! is_array( $entry ) || ! is_array( $entry['members'] ?? null ) ) {
				continue;
			}
			$current = ( $record['current'] ?? '' ) === $version;
			echo '<tr><td>' . esc_html( is_int( $entry['created'] ?? null ) ? wp_date( 'Y-m-d H:i T', $entry['created'] ) : __( 'Date unavailable', 'vaultweave' ) ) . ( $current ? ' <strong>' . esc_html__( 'Current', 'vaultweave' ) . '</strong>' : '' ) . '</td><td>' . esc_html( is_string( $entry['notes'] ?? null ) ? $entry['notes'] : '' ) . '</td><td>' . esc_html( count( $entry['members'] ) ) . '</td><td>';
			if ( 'protected' === ( $record['status'] ?? '' ) ) {
				echo '<a class="vwv-button vwv-button-secondary" href="' . esc_url( VWV_Delivery::vwv_url( $id, array( 'version' => $version ) ) ) . '">' . esc_html__( 'Download version', 'vaultweave' ) . '</a>';
				if ( ! $current && ! is_wp_error( $allowed ) ) {
					self::vwv_form( 'rollback_version', $id );
					echo '<input type="hidden" name="vwv_version" value="' . esc_attr( $version ) . '"><input type="hidden" name="vwv_expected" value="' . esc_attr( $record['current'] ) . '"><button class="vwv-button vwv-button-secondary" type="submit">' . esc_html__( 'Restore this version', 'vaultweave' ) . '</button></form>';
				}
			}
			echo '</td></tr>';
		}
		echo '</tbody></table></div></section>';
	}

	/**
	 * Checks ownership and checkout against the exact metadata candidate.
	 *
	 * @since 1.0.0
	 * @param array $record Exact current internal record.
	 * @return true|WP_Error Current editor authorization.
	 */
	private static function vwv_editable( array $record ) {
		if ( ! current_user_can( 'manage_vwv' ) && ( ! current_user_can( 'manage_own_vwv' ) || get_current_user_id() !== $record['owner'] ) ) {
			return new WP_Error( 'vwv_forbidden', __( 'You cannot replace this file.', 'vaultweave' ) );
		}
		return VWV_Documents::vwv_can_replace_record( $record );
	}

	/**
	 * Stages a replacement and durably reserves its recoverable publication.
	 *
	 * @since 1.0.0
	 * @param int    $id Existing protected file ID.
	 * @param string $source Caller-authorized uploaded replacement.
	 * @param string $expected Exact current version shown to the editor.
	 * @param string $notes Optional. Plain release notes. Default empty.
	 * @return array|WP_Error Updated record or a recoverable failure.
	 */
	public static function vwv_replace( $id, $source, $expected, $notes = '' ) {
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$allowed = self::vwv_editable( $record );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! is_string( $expected ) || ! preg_match( '/^[a-f0-9]{24}$/D', $expected ) || ( $record['current'] ?? '' ) !== $expected || 'protected' !== ( $record['status'] ?? '' ) || ! is_string( $notes ) || strlen( $notes ) > 4000 ) {
			return new WP_Error( 'vwv_version_changed', __( 'Reload the current protected version before replacing it.', 'vaultweave' ) );
		}
		$version = VWV_Vault::vwv_stage_file( $source );
		if ( is_wp_error( $version ) ) {
			return $version;
		}
		$version['notes'] = sanitize_textarea_field( $notes );
		$saved            = VWV_Store::vwv_mutate_record(
			$id,
			static function ( $candidate ) use ( $expected, $version ) {
				$allowed = self::vwv_editable( $candidate );
				if ( is_wp_error( $allowed ) ) {
					return $allowed;
				}
				$integration = $candidate['integration'] ?? array();
				if ( ! is_array( $integration ) || isset( $integration['version_pending'] ) || 'protected' !== ( $candidate['status'] ?? '' ) || ( $candidate['current'] ?? '' ) !== $expected || ! is_array( $candidate['versions'] ?? null ) || count( $candidate['versions'] ) >= 200 || isset( $candidate['versions'][ $version['id'] ] ) ) {
					return new WP_Error( 'vwv_version_changed', __( 'The version changed or its history needs review. Recovery copies and the source were retained.', 'vaultweave' ) );
				}
				$versions                       = $candidate['versions'];
				$versions[ $version['id'] ]     = $version;
				$integration['version_pending'] = array(
					'version'  => $version['id'],
					'previous' => $expected,
					'actor'    => get_current_user_id(),
				);
				return array(
					'status'      => 'updating',
					'versions'    => $versions,
					'integration' => $integration,
				);
			}
		);
		return is_wp_error( $saved ) ? $saved : self::vwv_finish_version( $id, $version['id'] );
	}

	/**
	 * Resumes one reserved replacement without restaging or losing its history.
	 *
	 * @since 1.0.0
	 * @param int    $id File ID.
	 * @param string $version Exact pending version ID.
	 * @return array|WP_Error Published record or preserved recovery state.
	 */
	public static function vwv_finish_version( $id, $version ) {
		if ( ! is_string( $version ) || ! preg_match( '/^[a-f0-9]{24}$/D', $version ) ) {
			return new WP_Error( 'vwv_version_pending', __( 'Choose a valid pending replacement.', 'vaultweave' ) );
		}
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$allowed = self::vwv_editable( $record );
		$pending = $record['integration']['version_pending'] ?? null;
		$entry   = $record['versions'][ $version ] ?? null;
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! is_array( $pending ) || ( $pending['version'] ?? '' ) !== $version || ( $record['current'] ?? '' ) !== ( $pending['previous'] ?? '' ) || 'updating' !== ( $record['status'] ?? '' ) || ! is_array( $entry ) || ! is_array( $entry['members'] ?? null ) || ! array_is_list( $entry['members'] ) || 1 !== count( $entry['members'] ) || ! VWV_Vault::vwv_valid_member( $entry['members'][0] ) || ! str_starts_with( $entry['members'][0]['path'], $version . '/' ) ) {
			return new WP_Error( 'vwv_version_pending', __( 'The pending replacement is unavailable. Its recovery bytes were retained.', 'vaultweave' ) );
		}
		$member = $entry['members'][0];
		$path   = VWV_Vault::vwv_root() . '/' . $member['path'];
		if ( ! VWV_Vault::vwv_contained( $path, VWV_Vault::vwv_root() ) || filesize( $path ) !== $member['size'] || ! hash_equals( $member['sha256'], (string) hash_file( 'sha256', $path ) ) ) {
			return new WP_Error( 'vwv_version_integrity', __( 'Replacement recovery bytes failed verification. No version was published.', 'vaultweave' ) );
		}
		$removed = VWV_Vault::vwv_remove_staged_source( $member );
		if ( is_wp_error( $removed ) ) {
			return $removed;
		}
		$saved = VWV_Store::vwv_notice_record(
			$id,
			static function ( $candidate ) use ( $pending, $entry, $version ) {
				$allowed = self::vwv_editable( $candidate );
				if ( is_wp_error( $allowed ) ) {
					return $allowed;
				}
				if ( 'updating' !== ( $candidate['status'] ?? '' ) || ( $candidate['integration']['version_pending'] ?? null ) !== $pending || ( $candidate['versions'][ $version ] ?? null ) !== $entry || ( $candidate['current'] ?? '' ) !== $pending['previous'] ) {
					return new WP_Error( 'vwv_version_changed', __( 'The pending version changed. Reload its recovery state.', 'vaultweave' ) );
				}
				$integration = $candidate['integration'];
				unset( $integration['version_pending'] );
				return array(
					'status'      => 'protected',
					'current'     => $version,
					'integration' => $integration,
				);
			},
			array(
				'kind'      => 'edit',
				'operation' => 'version:' . $version,
				'first'     => false,
			)
		);
		if ( is_wp_error( $saved ) ) {
			return $saved;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_array( $state ) && ( empty( $state['file_services']['encryption'] ) || empty( $state['file_services']['auto_encrypt'] ) ) ) {
			return $saved;
		}
		$selection = array(
			array(
				'version' => $version,
				'member'  => $member['id'],
			),
		);
		$encrypted = VWV_File_Runtime::vwv_automatic( $id, $selection );
		if ( is_wp_error( $encrypted ) ) {
			return new WP_Error(
				'vwv_automatic_encryption_review',
				__( 'The replacement was saved. Automatic encryption needs review; do not repeat the replacement.', 'vaultweave' ),
				array(
					'file'    => $id,
					'version' => $version,
				)
			);
		}
		return $saved;
	}

	/**
	 * Selects verified historical bytes without copying or deleting generations.
	 *
	 * @since 1.0.0
	 * @param int    $id Existing file ID.
	 * @param string $version Retained target version ID.
	 * @param string $expected Exact current version seen by the editor.
	 * @return array|WP_Error Updated current pointer or denied transition.
	 */
	public static function vwv_rollback( $id, $version, $expected ) {
		$record = VWV_Store::vwv_record( $id );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$allowed = self::vwv_editable( $record );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		if ( ! is_string( $version ) || ! preg_match( '/^[a-f0-9]{24}$/D', $version ) || ! is_string( $expected ) || ( $record['current'] ?? '' ) !== $expected || ! isset( $record['versions'][ $version ] ) ) {
			return new WP_Error( 'vwv_version_changed', __( 'Choose a retained version from the current history.', 'vaultweave' ) );
		}
		$entry = $record['versions'][ $version ];
		if ( ! is_array( $entry ) || ! is_array( $entry['members'] ?? null ) || ! array_is_list( $entry['members'] ) || ! $entry['members'] ) {
			return new WP_Error( 'vwv_version_integrity', __( 'The retained version definition needs recovery.', 'vaultweave' ) );
		}
		foreach ( $entry['members'] as $member ) {
			if ( ! VWV_Vault::vwv_valid_member( $member ) ) {
				return new WP_Error( 'vwv_version_integrity', __( 'The retained version definition needs recovery.', 'vaultweave' ) );
			}
			$bytes = VWV_File_Services::vwv_verify_member( $id, $version, $member['id'] );
			if ( is_wp_error( $bytes ) || ! hash_equals( $member['sha256'], $bytes['sha256'] ) ) {
				return new WP_Error( 'vwv_version_integrity', __( 'The retained version failed verification. The current version was preserved.', 'vaultweave' ) );
			}
		}
		return VWV_Store::vwv_notice_record(
			$id,
			static function ( $candidate ) use ( $version, $expected, $entry ) {
				$allowed = self::vwv_editable( $candidate );
				if ( is_wp_error( $allowed ) ) {
					return $allowed;
				}
				if ( 'protected' !== ( $candidate['status'] ?? '' ) || ( $candidate['current'] ?? '' ) !== $expected || ( $candidate['versions'][ $version ] ?? null ) !== $entry || isset( $candidate['integration']['version_pending'] ) ) {
					return new WP_Error( 'vwv_version_changed', __( 'The file changed concurrently. Reload its history.', 'vaultweave' ) );
				}
				return array( 'current' => $version );
			},
			array(
				'kind'      => 'edit',
				'operation' => 'rollback:' . wp_generate_uuid4(),
				'first'     => false,
			)
		);
	}
}
