<?php
/**
 * Confines ordinary native Media Library queries to the current uploader.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/** Adds owner restrictions without changing native delivery or query filters. */
final class VWV_Media_Visibility {

	/**
	 * Whether the three request-local hooks have been registered.
	 *
	 * @var bool
	 */
	private static $vwv_registered = false;

	/**
	 * Actual query objects selected in this request, with actor/context bindings.
	 *
	 * @var SplObjectStorage|null
	 */
	private static $vwv_queries = null;

	/**
	 * Registers the native list, grid and SQL restriction hooks once.
	 *
	 * @since 1.0.0
	 */
	public static function vwv_register() {
		if ( self::$vwv_registered ) {
			return;
		}
		self::$vwv_registered = true;
		self::$vwv_queries    = new SplObjectStorage();
		add_action( 'pre_get_posts', array( __CLASS__, 'vwv_query' ), PHP_INT_MAX );
		add_filter( 'ajax_query_attachments_args', array( __CLASS__, 'vwv_grid' ), PHP_INT_MAX );
		add_filter( 'posts_where', array( __CLASS__, 'vwv_where' ), PHP_INT_MAX, 2 );
	}

	/**
	 * Returns the actual ordinary uploader; managers and other actors bypass.
	 *
	 * @return int Positive current uploader ID, or zero when outside the scope.
	 */
	private static function vwv_actor() {
		$actor = get_current_user_id();
		return $actor > 0 && current_user_can( 'upload_files' ) && ! current_user_can( 'manage_vwv' ) ? $actor : 0;
	}

	/**
	 * Identifies the actual native list or authenticated grid dispatch context.
	 *
	 * @param string   $context Native list or grid context.
	 * @param WP_Query $query Optional. Actual list query. Default null.
	 * @return bool Whether the native context still matches.
	 */
	private static function vwv_context( $context, $query = null ) {
		global $pagenow;
		if ( ! is_admin() ) {
			return false;
		}
		if ( 'grid' === $context ) {
			return wp_doing_ajax() && doing_action( 'wp_ajax_query-attachments' );
		}
		if ( 'list' !== $context || wp_doing_ajax() || 'upload.php' !== $pagenow || ! $query || ! $query->is_main_query() ) {
			return false;
		}
		$screen = get_current_screen();
		return $screen && 'upload' === $screen->id && 'upload' === $screen->base;
	}

	/**
	 * Marks only arguments from the native authenticated attachments handler.
	 *
	 * @param array $args Existing native attachment query arguments.
	 * @return array Original arguments plus the request-local owner marker.
	 */
	public static function vwv_grid( $args ) {
		$actor = self::vwv_actor();
		if ( $actor && self::vwv_context( 'grid' ) ) {
			$args['vwv_media_visibility'] = array(
				'actor'   => $actor,
				'context' => 'grid',
			);
		}
		return $args;
	}

	/**
	 * Binds selected actual query objects; suppressed filters yield no rows.
	 *
	 * @param WP_Query $query Actual native query, modified only when selected.
	 */
	public static function vwv_query( $query ) {
		if ( 'attachment' !== $query->get( 'post_type' ) ) {
			return;
		}
		$actor   = self::vwv_actor();
		$binding = null;
		if ( $actor && self::vwv_context( 'list', $query ) ) {
			$binding = array(
				'actor'   => $actor,
				'context' => 'list',
			);
		} elseif ( self::vwv_context( 'grid' ) ) {
			$marker = $query->get( 'vwv_media_visibility' );
			if ( is_array( $marker ) && 2 === count( $marker ) && is_int( $marker['actor'] ?? null ) && $marker['actor'] > 0 && 'grid' === ( $marker['context'] ?? null ) ) {
				$binding = $marker;
			}
		}
		if ( null === $binding ) {
			return;
		}
		self::$vwv_queries[ $query ] = $binding;
		if ( $actor !== $binding['actor'] || $query->get( 'suppress_filters' ) ) {
			$query->set( 'post__in', array( 0 ) );
		}
	}

	/**
	 * Intersects the original SQL with the freshly rechecked actual uploader.
	 *
	 * @global wpdb $wpdb WordPress database API; no query is executed here.
	 * @param string   $where Existing SQL WHERE clause, retained exactly.
	 * @param WP_Query $query Actual query instance selected by the native hooks.
	 * @return string Original WHERE plus a mandatory owner or empty predicate.
	 */
	public static function vwv_where( $where, $query ) {
		global $wpdb;
		if ( ! self::$vwv_queries || ! self::$vwv_queries->contains( $query ) ) {
			return $where;
		}
		$binding = self::$vwv_queries[ $query ];
		$actor   = self::vwv_actor();
		if ( $actor !== $binding['actor'] || 'attachment' !== $query->get( 'post_type' ) || ! self::vwv_context( $binding['context'], $query ) ) {
			return $where . ' AND 1 = 0';
		}
		$owner = $wpdb->prepare( " AND {$wpdb->posts}.post_author = %d", $actor );
		return $where . ( is_string( $owner ) ? $owner : ' AND 1 = 0' );
	}
}
