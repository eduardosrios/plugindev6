<?php
/**
 * Access-filtered public file components and current-owner form controllers.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Shares one renderer between shortcodes and native builder adapters.
 *
 * @since 1.0.0
 */
final class VWV_Frontend {

	/**
	 * Request-local component sequence.
	 *
	 * @var int
	 */
	private static $vwv_sequence = 0;

	/**
	 * The published portal page that received private response headers.
	 *
	 * @var int
	 */
	private static $vwv_portal_page = 0;

	/**
	 * Request-owned denied staging directory.
	 *
	 * @var string
	 */
	private static $vwv_staging = '';


	/**
	 * Nonce-checked request-local feedback; never persisted or used for authorization.
	 *
	 * @var array
	 */
	private static $vwv_feedback = array();

	/**
	 * Optional trusted native search-plan provider; it can return query strings only.
	 *
	 * @var callable|null
	 */
	private static $vwv_search_bridge = null;

	/**
	 * Highest one-based page accepted by the local PDF extractor.
	 *
	 * @since 1.0.0
	 * @var int
	 */
	private const VWV_PDF_PAGE_LIMIT = 500;

	/**
	 * Supplies bounded server-only synonym/correction queries without changing authority.
	 *
	 * The callback receives phase expand|correct, original text and already admitted
	 * safe rows. It returns at most eight plain UTF-8 strings of 2..160 bytes.
	 * Correction is requested only after zero actual matches and is visibly disclosed.
	 *
	 * @since 1.0.0
	 * @param callable $bridge Trusted current-configuration search planner.
	 * @return void
	 */
	public static function vwv_set_search_bridge( callable $bridge ) {
		self::$vwv_search_bridge = $bridge;
	}

	/**
	 * Registers only the selected shortcodes and dedicated authenticated controller.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register() {
		self::vwv_register_assets();
		foreach ( array( 'library', 'search', 'portal', 'file', 'upload', 'my_files' ) as $view ) {
			add_shortcode( 'vaultweave_' . $view, array( __CLASS__, 'vwv_shortcode' ) );
		}
		add_action( 'admin_post_vwv_frontend', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'admin_post_nopriv_vwv_frontend', array( __CLASS__, 'vwv_handle' ) );
		add_action( 'template_redirect', array( __CLASS__, 'vwv_search_private_headers' ), 1 );
		add_action( 'template_redirect', array( __CLASS__, 'vwv_viewer_private_headers' ), 1 );
		add_action( 'template_redirect', array( __CLASS__, 'vwv_portal_private_headers' ), 2 );
	}

	/**
	 * Sends private headers before a singular native search mount reaches the theme.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_search_private_headers(): void {
		if ( ! is_singular() || headers_sent() ) {
			return;
		}
		$mount = get_queried_object();
		if ( ! $mount instanceof WP_Post ) {
			return;
		}
		if ( self::vwv_has_native_mount( $mount, 'search' ) ) {
			nocache_headers();
		}
	}

	/**
	 * Finds a registered block or shortcode in post content and synced patterns.
	 *
	 * @since 1.0.0
	 * @param WP_Post $mount Current singular post.
	 * @param string  $view Fixed private frontend view.
	 * @return bool Whether the response must remain private.
	 */
	private static function vwv_has_native_mount( WP_Post $mount, string $view ): bool {
		$registry  = WP_Block_Type_Registry::get_instance();
		$name      = 'vaultweave/' . $view;
		$tag       = 'vaultweave_' . $view;
		$has_block = $registry->is_registered( $name );
		$shortcode = shortcode_exists( $tag );
		if ( ! $has_block && ! $shortcode ) {
			return false;
		}

		$posts = array( $mount );
		$seen  = array( $mount->ID => true );
		$bytes = 2097152;
		$nodes = 2048;
		while ( $posts ) {
			$post    = array_pop( $posts );
			$content = $post->post_content;
			if ( ( $has_block && has_block( $name, $post ) ) || ( $shortcode && self::vwv_has_native_shortcode( $content, $tag ) ) ) {
				return true;
			}
			if ( ! $registry->is_registered( 'core/block' ) || ! has_block( 'core/block', $post ) ) {
				continue;
			}

			$bytes -= strlen( $content );
			if ( $bytes < 0 ) {
				return true;
			}
			$blocks = parse_blocks( $content );
			while ( $blocks ) {
				if ( --$nodes < 0 ) {
					return true;
				}
				$block = array_pop( $blocks );
				$ref   = $block['attrs']['ref'] ?? 0;
				if ( 'core/block' === $block['blockName'] && is_int( $ref ) && $ref > 0 && ! isset( $seen[ $ref ] ) ) {
					if ( count( $seen ) >= 64 ) {
						return true;
					}
					$seen[ $ref ] = true;
					$pattern      = get_post( $ref );
					if ( $pattern instanceof WP_Post && 'wp_block' === $pattern->post_type && 'publish' === $pattern->post_status && '' === $pattern->post_password ) {
						$posts[] = $pattern;
					}
				}
				foreach ( $block['innerBlocks'] as $inner ) {
					$blocks[] = $inner;
				}
			}
		}
		return false;
	}

	/**
	 * Identifies a native shortcode while respecting escaped shortcode text.
	 *
	 * @since 1.0.0
	 * @param string $content Post or synced pattern content.
	 * @param string $tag     Exact registered shortcode.
	 * @return bool Whether the shortcode is active.
	 */
	private static function vwv_has_native_shortcode( string $content, string $tag ): bool {
		if ( ! str_contains( $content, '[' . $tag ) ) {
			return false;
		}
		$pattern = '/' . get_shortcode_regex( array( $tag ) ) . '/';
		if ( preg_match_all( $pattern, $content, $matches, PREG_SET_ORDER ) ) {
			foreach ( $matches as $match ) {
				if ( '[' !== $match[1] || ']' !== ( $match[6] ?? '' ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Marks a saved protected viewer response private before template output.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_viewer_private_headers(): void {
		if ( ! is_singular() || headers_sent() ) {
			return;
		}
		$mount = get_queried_object();
		if ( $mount instanceof WP_Post && self::vwv_has_native_mount( $mount, 'viewer' ) ) {
			nocache_headers();
		}
	}

	/**
	 * Checks whether PHP has recorded private, nonstorable response headers.
	 *
	 * @since 1.0.0
	 * @return bool Whether both cache directives are present.
	 */
	public static function vwv_response_private(): bool {
		$directives = array();
		foreach ( headers_list() as $header ) {
			if ( 0 === stripos( $header, 'Cache-Control:' ) ) {
				foreach ( explode( ',', strtolower( substr( $header, 14 ) ) ) as $directive ) {
					$directives[ trim( $directive ) ] = true;
				}
			}
		}
		return isset( $directives['no-store'], $directives['private'] ) && ! isset( $directives['public'] );
	}

	/**
	 * Marks a published native portal response private before the theme renders.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_portal_private_headers(): void {
		self::$vwv_portal_page = 0;
		if ( ! is_singular() || headers_sent() ) {
			return;
		}
		$mount = get_queried_object();
		if ( ! $mount instanceof WP_Post || 'publish' !== $mount->post_status ) {
			return;
		}
		if ( ! self::vwv_has_native_mount( $mount, 'portal' )
			&& ( ! is_callable( array( 'VWV_Builders', 'vwv_elementor_portal_mount' ) ) || ! VWV_Builders::vwv_elementor_portal_mount( $mount ) ) ) {
			return;
		}
		nocache_headers();
		header( 'Cache-Control: private, no-store, max-age=0', true );
		header( 'Referrer-Policy: no-referrer', true );
		self::$vwv_portal_page = $mount->ID;
	}

	/**
	 * Maps the exact shortcode names to the shared renderer.
	 *
	 * @since 1.0.0
	 * @param array|string $attributes Shortcode attributes.
	 * @param string|null  $content Unused shortcode content.
	 * @param string       $tag Registered shortcode name.
	 * @return string Safe component HTML.
	 */
	public static function vwv_shortcode( $attributes = array(), $content = null, $tag = '' ) {
		$views = array(
			'vaultweave_library'  => 'library',
			'vaultweave_search'   => 'search',
			'vaultweave_portal'   => 'portal',
			'vaultweave_file'     => 'file',
			'vaultweave_upload'   => 'upload',
			'vaultweave_my_files' => 'my_files',
		);
		return isset( $views[ $tag ] ) ? self::vwv_render( $views[ $tag ], is_array( $attributes ) ? $attributes : array(), 'vaultweave_file' === $tag ) : '';
	}

	/**
	 * Returns the exact semantic HTML contract consumed by external renderer adapters.
	 *
	 * @since 1.0.0
	 * @return array Allowed elements and validated template styles; no scripts or event handlers.
	 */
	public static function vwv_allowed_html() {
		$common = array(
			'id'               => true,
			'class'            => true,
			'aria-label'       => true,
			'aria-labelledby'  => true,
			'aria-describedby' => true,
			'role'             => true,
			'hidden'           => true,
			'open'             => true,
		);
		$html   = array();
		foreach ( array( 'section', 'header', 'div', 'p', 'h2', 'h3', 'h4', 'ul', 'li', 'dl', 'dt', 'dd', 'strong', 'span', 'nav', 'details', 'summary', 'fieldset', 'legend', 'table', 'thead', 'tbody', 'tr', 'caption' ) as $tag ) {
			$html[ $tag ] = $common;
		}
		$html['a']        = $common + array(
			'href'         => true,
			'rel'          => true,
			'aria-current' => true,
		);
		$html['form']     = $common + array(
			'method'          => true,
			'action'          => true,
			'enctype'         => true,
			'data-vwv-submit' => true,
			'data-vwv-max'    => true,
		);
		$html['input']    = $common + array(
			'name'         => true,
			'type'         => true,
			'value'        => true,
			'required'     => true,
			'maxlength'    => true,
			'min'          => true,
			'max'          => true,
			'step'         => true,
			'accept'       => true,
			'autocomplete' => true,
		);
		$html['textarea'] = $common + array(
			'name'      => true,
			'rows'      => true,
			'maxlength' => true,
			'required'  => true,
		);
		$html['select']   = $common + array( 'name' => true );
		$html['option']   = array(
			'value'    => true,
			'selected' => true,
		);
		$html['label']    = $common + array( 'for' => true );
		$html['button']   = $common + array(
			'type'     => true,
			'name'     => true,
			'value'    => true,
			'disabled' => true,
		);
		$html['th']       = $common + array( 'scope' => true );
		$html['td']       = $common;
		$html['time']     = $common + array( 'datetime' => true );
		$html['output']   = $common + array(
			'aria-live'           => true,
			'data-vwv-status'     => true,
			'data-vwv-uploading'  => true,
			'data-vwv-size-error' => true,
			'data-vwv-error'      => true,
			'data-vwv-different'  => true,
			'data-vwv-received'   => true,
			'data-vwv-complete'   => true,
			'data-vwv-release'    => true,
		);
		if ( is_callable( array( 'VWV_Reader', 'vwv_allowed_html' ) ) ) {
			foreach ( VWV_Reader::vwv_allowed_html() as $tag => $attributes ) {
				$html[ $tag ] = ( $html[ $tag ] ?? array() ) + $attributes;
			}
		}
		if ( is_callable( array( 'VWV_Package_Host', 'vwv_allowed_html' ) ) ) {
			foreach ( VWV_Package_Host::vwv_allowed_html() as $tag => $attributes ) {
				$html[ $tag ] = ( $html[ $tag ] ?? array() ) + $attributes;
			}
		}
		$html['div']                      += array(
			'data-vwv-upload-gate' => true,
			'data-vwv-gate'        => true,
			'data-vwv-gate-widget' => true,
		);
		$html['p']['data-vwv-gate-status'] = true;
		$html['p']['aria-live']            = true;
		$html['noscript']                  = array();
		if ( is_callable( array( 'VWV_Templates', 'vwv_allowed_html' ) ) ) {
			foreach ( VWV_Templates::vwv_allowed_html() as $tag => $attributes ) {
				$html[ $tag ] = ( $html[ $tag ] ?? array() ) + $attributes;
			}
		}
		return $html;
	}

	/**
	 * Renders a selected component for the actual current request subject.
	 *
	 * @since 1.0.0
	 * @param string $view Library, search, portal, file, upload or my_files.
	 * @param array  $attributes Display options and optional library/search category scope.
	 * @param bool   $fixed_file_shortcode Whether this came from the native fixed file shortcode.
	 * @return string Safe HTML without private paths or mutation side effects.
	 */
	public static function vwv_render( $view, array $attributes = array(), bool $fixed_file_shortcode = false ) {
		$attributes = self::vwv_attributes( $view, $attributes );
		if ( is_wp_error( $attributes ) ) {
			return self::vwv_notice( __( 'This file component is unavailable. Check its display settings.', 'vaultweave' ) );
		}
		if ( 'search' === $view && headers_sent() && ! self::vwv_response_private() ) {
			return self::vwv_notice( __( 'Search is unavailable on this page.', 'vaultweave' ) );
		}
		self::vwv_assets();
		if ( ! headers_sent() ) {
			nocache_headers();
		}
		$instance = 'vwv_public_' . ( ++self::$vwv_sequence );
		$title    = $attributes['title'];
		if ( '' === $title ) {
			$titles = array(
				'library'  => __( 'Private library', 'vaultweave' ),
				'search'   => __( 'Search files', 'vaultweave' ),
				'portal'   => __( 'Client portal', 'vaultweave' ),
				'file'     => __( 'File details', 'vaultweave' ),
				'upload'   => __( 'Upload a file', 'vaultweave' ),
				'my_files' => __( 'My files', 'vaultweave' ),
			);
			$title  = $titles[ $view ];
		}
		$html = '<section class="vwv-public" id="' . esc_attr( $instance ) . '" aria-labelledby="' . esc_attr( $instance . '_heading' ) . '"><header class="vwv-public-header"><p class="vwv-public-eyebrow">' . esc_html__( 'VaultWeave', 'vaultweave' ) . '</p><h2 id="' . esc_attr( $instance . '_heading' ) . '">' . esc_html( $title ) . '</h2></header><div class="vwv-public-body">';
		if ( in_array( $view, array( 'portal', 'my_files', 'upload' ), true ) && ! get_current_user_id() ) {
			$html .= '<p>' . esc_html__( 'Sign in to open your private workspace.', 'vaultweave' ) . '</p><a class="vwv-public-button" href="' . esc_url( wp_login_url( self::vwv_return_url() ) ) . '">' . esc_html__( 'Sign in', 'vaultweave' ) . '</a>';
		} elseif ( 'upload' === $view ) {
			$html .= self::vwv_upload_form( $instance );
		} elseif ( 'file' === $view ) {
			$html .= self::vwv_detail( $attributes['id'], $instance, $fixed_file_shortcode );
		} else {
			$html .= self::vwv_listing( $view, $attributes, $instance );
			if ( 'portal' === $view ) {
				if ( null === filter_input( INPUT_GET, $instance . '_file', FILTER_UNSAFE_RAW ) ) {
					$html .= self::vwv_portal_intake( $instance, min( 20, $attributes['per_page'] ) );
					$html .= is_callable( array( 'VWV_Reader', 'vwv_render' ) ) && is_callable( array( 'VWV_Reader', 'vwv_allowed_html' ) ) ? VWV_Reader::vwv_render( 'portal', array( 'per_page' => min( 50, $attributes['per_page'] ) ) ) : self::vwv_notice( __( 'Reader preferences are currently unavailable.', 'vaultweave' ) );
				}
				$html .= '<details class="vwv-public-panel"><summary>' . esc_html__( 'Upload a file', 'vaultweave' ) . '</summary>' . self::vwv_upload_form( $instance . '_upload' ) . '</details>';
			}
		}
		return $html . '</div></section>';
	}

	/**
	 * Renders current assigned requests only on the protected native portal overview.
	 *
	 * @since 1.0.0
	 * @param string $instance Current portal instance.
	 * @param int    $size Bounded panel page size.
	 * @return string Safe request panel or an empty string outside its native mount.
	 */
	private static function vwv_portal_intake( string $instance, int $size ): string {
		if ( ! self::$vwv_portal_page || get_the_ID() !== self::$vwv_portal_page || ! self::vwv_response_private() || ! is_callable( array( 'VWV_Access_UI', 'vwv_render_assigned_intake' ) ) ) {
			return '';
		}
		$key   = $instance . '_requests_page';
		$base  = self::vwv_listing_permalink();
		$state = self::vwv_listing_queries();
		$input = filter_input_array( INPUT_GET, FILTER_UNSAFE_RAW );
		foreach ( is_array( $input ) ? $input : array() as $param => $value ) {
			if ( is_string( $param ) && preg_match( '/^vwv_public_[1-9][0-9]{0,3}_requests_page$/D', $param ) ) {
				$page = self::vwv_integer( $value, 1, 10000 );
				if ( ! is_wp_error( $page ) ) {
					$state[ $param ] = $page;
				}
			}
		}
		$url = static function ( int $page ) use ( $base, $key, $state ): string {
			return add_query_arg( array( $key => $page ) + $state, $base );
		};
		return VWV_Access_UI::vwv_render_assigned_intake( $state[ $key ] ?? 1, $size, $instance, $url );
	}

	/**
	 * Validates non-authoritative display configuration shared with builders.
	 *
	 * @since 1.0.0
	 * @param string $view Selected view.
	 * @param array  $input Untrusted display attributes.
	 * @return array|WP_Error Typed display values.
	 */
	private static function vwv_attributes( $view, array $input ) {
		$keys = array( 'id', 'title', 'per_page', 'presentation' );
		if ( in_array( $view, array( 'library', 'search' ), true ) ) {
			$keys[] = 'category';
		}
		if ( ! in_array( $view, array( 'library', 'search', 'portal', 'file', 'upload', 'my_files' ), true ) || array_diff( array_keys( $input ), $keys ) ) {
			return self::vwv_error( 'attributes' );
		}
		$id       = self::vwv_integer( $input['id'] ?? 0, 0, PHP_INT_MAX );
		$size     = self::vwv_integer( $input['per_page'] ?? 20, 1, 100 );
		$title    = $input['title'] ?? '';
		$mode     = $input['presentation'] ?? 'list';
		$category = self::vwv_integer( $input['category'] ?? 0, 0, PHP_INT_MAX );
		if ( is_wp_error( $id ) || is_wp_error( $category ) || is_wp_error( $size ) || ( 'file' === $view && ! $id ) || ! is_string( $title ) || strlen( $title ) > 160 || sanitize_text_field( $title ) !== $title || ! in_array( $mode, array( 'list', 'grid', 'tree', 'table' ), true ) ) {
			return self::vwv_error( 'attributes' );
		}
		return array(
			'id'           => $id,
			'title'        => $title,
			'per_page'     => $size,
			'presentation' => $mode,
			'category'     => $category,
		);
	}

	/**
	 * Enqueues local assets only when a real component is rendered.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_register_assets() {
		wp_register_style( 'vwv-frontend', VWV_URL . 'assets/css/frontend.css', array(), VWV_VERSION );
		wp_register_script( 'vwv-frontend', VWV_URL . 'assets/js/frontend.js', array(), VWV_VERSION, true );
	}

	/**
	 * Enqueues registered local assets for an actual component.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private static function vwv_assets() {
		self::vwv_register_assets();
		wp_enqueue_style( 'vwv-frontend' );
		wp_enqueue_script( 'vwv-frontend' );
	}

	/**
	 * Validates per-instance GET filters without performing any writes.
	 *
	 * @since 1.0.0
	 * @param array $input Untrusted query values.
	 * @return array|WP_Error Fixed typed query.
	 */
	public static function vwv_query( array $input ) {
		$query = array(
			'q'        => '',
			'category' => 0,
			'tag'      => 0,
			'year'     => '',
			'from'     => '',
			'to'       => '',
			'field'    => '',
			'value'    => '',
			'sort'     => 'title',
			'page'     => 1,
		);
		if ( array_diff( array_keys( $input ), array_keys( $query ) ) ) {
			return self::vwv_error( 'query' );
		}
		foreach ( $input as $key => $value ) {
			if ( in_array( $key, array( 'category', 'tag', 'page' ), true ) ) {
				$value = self::vwv_integer( $value, 'page' === $key ? 1 : 0, PHP_INT_MAX );
			} elseif ( ! is_string( $value ) || strlen( $value ) > 160 || sanitize_text_field( $value ) !== $value ) {
				return self::vwv_error( 'query' );
			}
			if ( is_wp_error( $value ) ) {
				return $value;
			}
			$query[ $key ] = $value;
		}
		foreach ( array( 'from', 'to' ) as $key ) {
			$value = $query[ $key ];
			if ( '' !== $value && ( ! preg_match( '/^([0-9]{4})-([0-9]{2})-([0-9]{2})$/D', $value, $parts ) || ! checkdate( (int) $parts[2], (int) $parts[3], (int) $parts[1] ) ) ) {
				return self::vwv_error( 'query_date' );
			}
		}
		if ( ( '' !== $query['from'] && '' !== $query['to'] && $query['from'] > $query['to'] ) || ( '' !== $query['year'] && ! preg_match( '/^[0-9]{4}$/D', $query['year'] ) ) || ! in_array( $query['sort'], array( 'title', 'newest', 'oldest' ), true ) || ( '' !== $query['field'] && ! preg_match( '/^[a-z][a-z0-9_]{0,63}$/D', $query['field'] ) ) ) {
			return self::vwv_error( 'query' );
		}
		return $query;
	}

	/**
	 * Collects bounded current authorized metadata before facets, filtering or counts.
	 *
	 * @since 1.0.0
	 * @param bool $own Whether to restrict the native query to the actual owner's files.
	 * @param int  $category Fixed display scope, or zero for all authorized categories.
	 * @param bool $include_file_details Whether the Library table needs file type and size.
	 * @return array|WP_Error Safe display rows; no denied title, facet or count is returned.
	 */
	private static function vwv_catalog( $own, int $category, bool $include_file_details = false ) {
		$actor    = get_current_user_id();
		$rows     = array();
		$deadline = microtime( true ) + 10;
		for ( $page = 1; $page <= 50; ++$page ) {
			$args = array(
				'post_type'        => 'vwv_file',
				'post_status'      => 'private',
				'posts_per_page'   => 100,
				'paged'            => $page,
				'orderby'          => 'ID',
				'order'            => 'ASC',
				'fields'           => 'ids',
				'suppress_filters' => false,
				'no_found_rows'    => true,
			);
			if ( $own ) {
				$args['author'] = $actor;
			}
			$ids    = get_posts( $args );
			$scoped = self::vwv_catalog_scope( array_map( 'intval', $ids ), $category );
			if ( is_wp_error( $scoped ) ) {
				return $scoped;
			}
			if ( $scoped && ! $own && is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_access' ) ) ) {
				$prepared = VWV_Commerce_Runtime::vwv_prepare_access( $scoped );
				if ( is_wp_error( $prepared ) ) {
					return $prepared;
				}
			}
			foreach ( $scoped as $id ) {
				if ( microtime( true ) > $deadline || count( $rows ) >= 500 ) {
					return self::vwv_error( 'catalog_limit' );
				}
				$row = $own ? self::vwv_owner_row( $id ) : VWV_Policy::vwv_public_record( $id, $actor, true, $include_file_details );
				if ( is_wp_error( $row ) || ! self::vwv_in_library_scope( $row, $category ) ) {
					continue;
				}
				$row['date'] = get_post_time( 'Y-m-d', false, $id );
				$row['tags'] = array();
				$terms       = wp_get_object_terms( $id, 'vwv_tag' );
				foreach ( is_wp_error( $terms ) ? array() : $terms as $term ) {
					$row['tags'][] = array(
						'id'   => (int) $term->term_id,
						'name' => sanitize_text_field( $term->name ),
					);
				}
				$rows[ $id ] = $row;
			}
			if ( count( $ids ) < 100 ) {
				return $rows;
			}
		}
		return self::vwv_error( 'catalog_limit' );
	}

	/**
	 * Narrows a bounded batch by exact category membership before commerce preparation.
	 *
	 * @since 1.0.0
	 * @param int[] $ids Native file IDs selected for this page.
	 * @param int   $category Fixed category, or zero for all authorized categories.
	 * @return int[]|WP_Error Scoped IDs or an unavailable native category query.
	 */
	private static function vwv_catalog_scope( array $ids, int $category ): array|WP_Error {
		if ( 0 === $category || ! $ids ) {
			return $ids;
		}
		$terms = wp_get_object_terms(
			$ids,
			'vwv_category',
			array(
				'fields'                 => 'all_with_object_id',
				'include'                => array( $category ),
				'update_term_meta_cache' => false,
			)
		);
		if ( is_wp_error( $terms ) ) {
			return $terms;
		}

		$included = array();
		foreach ( $terms as $term ) {
			if ( $category === (int) $term->term_id ) {
				$included[] = (int) $term->object_id;
			}
		}
		return array_values( array_intersect( $ids, $included ) );
	}

	/**
	 * Applies a configured category to an already authorized display record.
	 *
	 * @since 1.0.0
	 * @param array $row Authorized display record.
	 * @param int   $category Fixed category, or zero for all authorized categories.
	 * @return bool Whether the record is in the configured scope.
	 */
	private static function vwv_in_library_scope( array $row, int $category ): bool {
		return 0 === $category || in_array( $category, array_column( $row['categories'], 'id' ), true );
	}

	/**
	 * Returns only actual-current-owner management metadata, including pending state.
	 *
	 * @since 1.0.0
	 * @param int $id Native file identifier.
	 * @return array|WP_Error Safe owner display data.
	 */
	private static function vwv_owner_row( $id ) {
		$record = self::vwv_owned( $id );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$row = VWV_Policy::vwv_public_record( $id, get_current_user_id(), true );
		if ( ! is_wp_error( $row ) ) {
			return $row;
		}
		return array(
			'id'          => $id,
			'title'       => sanitize_text_field( $record['title'] ),
			'description' => wp_kses_post( $record['description'] ),
			'owner'       => '',
			'version'     => '',
			'status'      => sanitize_key( $record['status'] ?? '' ),
			'metadata'    => array(),
			'categories'  => array(),
			'actions'     => array( 'download' => false ),
			'url'         => '',
		);
	}

	/**
	 * Filters already-authorized rows; full-text snippets retain native byte admission.
	 *
	 * @since 1.0.0
	 * @param array $rows                Current safe rows.
	 * @param array $query               Typed filter values.
	 * @param float $deadline            Cooperative whole-search deadline.
	 * @param array $hits                First permitted indexed hit per file for this term.
	 * @param bool  $coverage_incomplete Whether admitted content could not be searched.
	 * @return array|WP_Error Matching safe rows or explicit bounded-search failure.
	 */
	private static function vwv_filter( array $rows, array $query, $deadline, array &$hits, bool &$coverage_incomplete ) {
		if ( strlen( $query['q'] ) >= 2 && $rows && is_callable( array( 'VWV_Documents', 'vwv_search_with_coverage' ) ) ) {
			foreach ( array_keys( $rows ) as $id ) {
				if ( microtime( true ) > $deadline ) {
					return self::vwv_error( 'search_limit' );
				}
				$search = VWV_Documents::vwv_search_with_coverage( $query['q'], $id, get_current_user_id() );
				if ( is_wp_error( $search ) ) {
					return $search;
				}
				$coverage_incomplete = $coverage_incomplete || $search['coverage_incomplete'];
				if ( $search['hits'] ) {
					$hit                = $search['hits'][0];
					$hits[ $hit['id'] ] = array(
						'snippet' => $hit['snippet'],
						'term'    => $query['q'],
						'page'    => 'pdf_page' === $hit['location_kind'] && $hit['page'] > 0 && $hit['page'] <= self::VWV_PDF_PAGE_LIMIT ? $hit['page'] : 0,
					);
				}
			}
		}
		return array_filter(
			$rows,
			static function ( $row ) use ( $query, $hits ) {
				$metadata = array_map(
					static function ( $value ) {
						return is_bool( $value ) ? ( $value ? 'true' : 'false' ) : (string) $value;
					},
					$row['metadata']
				);
				$corpus   = $row['title'] . ' ' . wp_strip_all_tags( $row['description'] ) . ' ' . implode( ' ', $metadata );
				return ( '' === $query['q'] || isset( $hits[ $row['id'] ] ) || false !== mb_stripos( $corpus, $query['q'], 0, 'UTF-8' ) ) && ( ! $query['category'] || in_array( $query['category'], array_column( $row['categories'], 'id' ), true ) ) && ( ! $query['tag'] || in_array( $query['tag'], array_column( $row['tags'], 'id' ), true ) ) && ( '' === $query['year'] || substr( $row['date'], 0, 4 ) === $query['year'] ) && ( '' === $query['from'] || $row['date'] >= $query['from'] ) && ( '' === $query['to'] || $row['date'] <= $query['to'] ) && self::vwv_matches_field( $row['facets'] ?? array(), $metadata, $query['field'], $query['value'] );
			}
		);
	}

	/**
	 * Matches a complete custom filter against its approved field type.
	 *
	 * @since 1.0.0
	 * @param array  $facets Approved field labels, types and values.
	 * @param array  $metadata Approved scalars formatted for search.
	 * @param string $field Requested field key, or empty.
	 * @param string $value Requested value, or empty.
	 * @return bool Whether the row matches or the filter is incomplete.
	 */
	private static function vwv_matches_field( array $facets, array $metadata, string $field, string $value ): bool {
		if ( '' === $field || '' === $value ) {
			return true;
		}
		if ( ! isset( $facets[ $field ], $metadata[ $field ] ) ) {
			return false;
		}
		$display = $metadata[ $field ];
		$type    = $facets[ $field ]['type'];
		if ( 'number' === $type ) {
			$decimal = self::vwv_decimal_key( $value );
			return '' !== $decimal && self::vwv_decimal_key( $display ) === $decimal;
		}
		return match ( $type ) {
			'text' => false !== mb_stripos( $display, $value, 0, 'UTF-8' ),
			'boolean', 'date', 'choice' => $display === $value,
			default => false,
		};
	}

	/**
	 * Normalizes a decimal for exact comparison without float conversion.
	 *
	 * @since 1.0.0
	 * @param string $number Bounded decimal input or projected number.
	 * @return string Canonical signed coefficient and power, or empty for invalid input.
	 */
	private static function vwv_decimal_key( string $number ): string {
		if ( ! preg_match( '/^([+-]?)([0-9]+)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]{1,3}))?$/D', $number, $parts ) ) {
			return '';
		}
		$fraction = $parts[3] ?? '';
		$digits   = ltrim( $parts[2] . $fraction, '0' );
		if ( '' === $digits ) {
			return '0';
		}
		$coefficient = rtrim( $digits, '0' );
		$power       = (int) ( $parts[4] ?? 0 ) - strlen( $fraction ) + strlen( $digits ) - strlen( $coefficient );
		return ( '-' === $parts[1] ? '-' : '' ) . $coefficient . 'e' . $power;
	}

	/**
	 * Applies bounded trusted query plans to already admitted records only.
	 *
	 * @since 1.0.0
	 * @param array $rows Safe authorized metadata scope.
	 * @param array $query Typed native filters.
	 * @return array|WP_Error Actual rows, permitted hits, disclosed correction terms and index coverage.
	 */
	private static function vwv_search_rows( array $rows, array $query ) {
		$deadline            = microtime( true ) + 20;
		$scope               = array_replace( $query, array( 'q' => '' ) );
		$hits                = array();
		$coverage_incomplete = false;
		$candidates          = self::vwv_filter( $rows, $scope, $deadline, $hits, $coverage_incomplete );
		if ( is_wp_error( $candidates ) ) {
			return $candidates;
		}

		$corrected = array();
		if ( '' === $query['q'] || ! $candidates ) {
			return array(
				'rows'                => $candidates,
				'hits'                => $hits,
				'correction'          => $corrected,
				'coverage_incomplete' => false,
			);
		}

		$matches = self::vwv_filter( $candidates, $query, $deadline, $hits, $coverage_incomplete );
		if ( is_wp_error( $matches ) ) {
			return $matches;
		}
		$bridge = self::$vwv_search_bridge ?? array( __CLASS__, 'vwv_local_search_terms' );
		foreach ( array( 'expand', 'correct' ) as $phase ) {
			if ( 'correct' === $phase && $matches ) {
				break;
			}
			try {
				$terms = call_user_func( $bridge, $phase, $query['q'], $candidates );
			} catch ( Throwable $exception ) {
				return self::vwv_error( 'search_plan' );
			}
			if ( ! is_array( $terms ) || ! array_is_list( $terms ) || count( $terms ) > 8 ) {
				return self::vwv_error( 'search_plan' );
			}
			foreach ( $terms as $term ) {
				if ( ! self::vwv_valid_search_term( $term ) ) {
					return self::vwv_error( 'search_plan' );
				}
				$expanded      = $query;
				$expanded['q'] = $term;
				$expanded_hits = array();
				$found         = self::vwv_filter( $candidates, $expanded, $deadline, $expanded_hits, $coverage_incomplete );
				if ( is_wp_error( $found ) ) {
					return $found;
				}
				$matches += $found;
				$hits    += $expanded_hits;
				if ( 'correct' === $phase && $found ) {
					$corrected[] = $term;
				}
			}
		}
		return array(
			'rows'                => $matches,
			'hits'                => $hits,
			'correction'          => $corrected,
			'coverage_incomplete' => $coverage_incomplete,
		);
	}

	/**
	 * Checks one local or override search term without changing its literal value.
	 *
	 * @since 1.0.0
	 * @param mixed $term Proposed search term.
	 * @return bool Whether the existing query engine can safely use it.
	 */
	private static function vwv_valid_search_term( $term ): bool {
		return is_string( $term ) && strlen( $term ) >= 2 && strlen( $term ) <= 160 && mb_check_encoding( $term, 'UTF-8' ) && sanitize_text_field( $term ) === $term;
	}

	/**
	 * Plans alternate local queries without reading outside the admitted candidates.
	 *
	 * @since 1.0.0
	 * @param string $phase Expand configured synonyms or correct after zero results.
	 * @param string $query Original literal query.
	 * @param array  $rows Currently admitted rows after active display filters.
	 * @return string[] At most eight alternative terms.
	 */
	private static function vwv_local_search_terms( string $phase, string $query, array $rows ): array {
		if ( ! $rows || ! self::vwv_valid_search_term( $query ) ) {
			return array();
		}

		$query = mb_strtolower( $query, 'UTF-8' );
		if ( 'expand' === $phase ) {
			/**
			 * Filters local library search synonyms for a complete lowercase query.
			 *
			 * Provide up to 100 query keys with lists of up to eight 2–160 byte UTF-8
			 * search strings. Only the named current query's alternatives are used.
			 *
			 * @since 1.0.0
			 * @param array<string,string[]> $synonyms Local search aliases.
			 */
			$synonyms = apply_filters( 'vwv_search_synonyms', array() );
			$entries  = is_array( $synonyms ) && count( $synonyms ) <= 100 ? ( $synonyms[ $query ] ?? array() ) : array();
			if ( ! is_array( $entries ) || ! array_is_list( $entries ) || count( $entries ) > 8 ) {
				return array();
			}

			$terms = array();
			foreach ( $entries as $term ) {
				if ( self::vwv_valid_search_term( $term ) && mb_strtolower( $term, 'UTF-8' ) !== $query ) {
					$terms[] = $term;
				}
			}
			return array_values( array_unique( $terms ) );
		}

		if ( ! preg_match( '/^\p{L}{4,32}$/uD', $query ) ) {
			return array();
		}

		$characters  = mb_str_split( $query, 1, 'UTF-8' );
		$corrections = array();
		foreach ( $rows as $row ) {
			if ( strlen( $row['title'] ) > 640 ) {
				continue;
			}
			$title = mb_strtolower( $row['title'], 'UTF-8' );
			if ( ! preg_match_all( '/(?<!\p{L})\p{L}{4,32}(?!\p{L})/u', $title, $words ) ) {
				continue;
			}
			foreach ( $words[0] as $word ) {
				if ( self::vwv_one_search_edit( $characters, mb_str_split( $word, 1, 'UTF-8' ) ) ) {
					$corrections[ $word ] = true;
				}
			}
		}
		ksort( $corrections, SORT_STRING );
		return array_slice( array_keys( $corrections ), 0, 8 );
	}

	/**
	 * Accepts one letter insertion, deletion, substitution or adjacent swap.
	 *
	 * @since 1.0.0
	 * @param string[] $first Original query characters.
	 * @param string[] $second Candidate title-word characters.
	 * @return bool Whether exactly one supported edit is needed.
	 */
	private static function vwv_one_search_edit( array $first, array $second ): bool {
		if ( count( $first ) > count( $second ) ) {
			return self::vwv_one_search_edit( $second, $first );
		}

		$length     = count( $first );
		$difference = count( $second ) - $length;
		if ( $difference > 1 ) {
			return false;
		}

		$index = 0;
		while ( $index < $length && $first[ $index ] === $second[ $index ] ) {
			++$index;
		}
		if ( 1 === $difference ) {
			return array_slice( $first, $index ) === array_slice( $second, $index + 1 );
		}
		if ( $index >= $length ) {
			return false;
		}
		if ( array_slice( $first, $index + 1 ) === array_slice( $second, $index + 1 ) ) {
			return true;
		}

		return $index + 1 < $length && $first[ $index ] === $second[ $index + 1 ] && $first[ $index + 1 ] === $second[ $index ] && array_slice( $first, $index + 2 ) === array_slice( $second, $index + 2 );
	}

	/**
	 * Renders independent search, real facets, sorted pages and owner forms.
	 *
	 * @since 1.0.0
	 * @param string $view Current listing view.
	 * @param array  $attributes Typed display attributes.
	 * @param string $instance Unique component identifier.
	 * @return string Safe listing HTML.
	 */
	private static function vwv_listing( $view, array $attributes, $instance ) {
		$native_route = in_array( $view, array( 'library', 'search' ), true );
		$permalink    = get_permalink();
		$action       = $native_route ? self::vwv_listing_permalink() : self::vwv_return_url( $permalink ? $permalink : home_url( '/' ) );
		$navigation   = $native_route ? add_query_arg( urlencode_deep( self::vwv_listing_queries() ), $action ) : self::vwv_return_url();
		$selected     = filter_input( INPUT_GET, $instance . '_file', FILTER_UNSAFE_RAW );
		if ( null !== $selected ) {
			$selected = self::vwv_integer( $selected, 1, PHP_INT_MAX );
			return is_wp_error( $selected ) ? self::vwv_notice( __( 'This file is unavailable.', 'vaultweave' ) ) : self::vwv_detail( $selected, $instance, false, $attributes['category'], $native_route ? $navigation : null );
		}
		$input = filter_input( INPUT_GET, $instance, FILTER_UNSAFE_RAW, FILTER_REQUIRE_ARRAY );
		$input = is_array( $input ) ? $input : array();
		if ( 'search' === $view ) {
			$input = array_intersect_key(
				$input,
				array(
					'q'    => true,
					'page' => true,
				)
			);
		}
		$query = self::vwv_query( $input );
		if ( is_wp_error( $query ) ) {
			return self::vwv_notice( __( 'This library cannot be displayed with the current filters or scope. Adjust the filters or contact the file owner.', 'vaultweave' ) );
		}
		if ( 'search' === $view && '' === $query['q'] ) {
			return self::vwv_filters( array(), $query, $instance, true, $action );
		}
		$mode             = $attributes['presentation'];
		$document_columns = 'library' === $view && 'table' === $mode;
		$rows             = self::vwv_catalog( 'my_files' === $view, $attributes['category'], $document_columns );
		if ( is_wp_error( $rows ) ) {
			return self::vwv_notice( __( 'This library cannot be displayed with the current filters or scope. Adjust the filters or contact the file owner.', 'vaultweave' ) );
		}
		$field_labels = 'search' === $view ? array() : self::vwv_field_labels( $rows );
		$html         = self::vwv_filters( $rows, $query, $instance, 'search' === $view, $action, $field_labels );
		$search       = self::vwv_search_rows( $rows, $query );
		if ( is_wp_error( $search ) ) {
			return self::vwv_notice( __( 'The configured search expansion is unavailable. Try another search or contact the file owner.', 'vaultweave' ) );
		}
		$rows = $search['rows'];
		if ( $native_route && $search['coverage_incomplete'] ) {
			$html .= '<p class="vwv-public-help">' . esc_html__( 'Some available files could not be searched by content.', 'vaultweave' ) . '</p>';
		}
		if ( $search['correction'] ) {
			/* translators: %s: actual server-supplied correction query used after no results. */
			$html .= '<p class="vwv-public-help">' . esc_html( sprintf( __( 'No results matched the original search. Showing results for: %s', 'vaultweave' ), implode( ', ', $search['correction'] ) ) ) . '</p>';
		}
		usort(
			$rows,
			static function ( $left, $right ) use ( $query ) {
				$result = 'title' === $query['sort'] ? strnatcasecmp( $left['title'], $right['title'] ) : strcmp( $left['date'], $right['date'] );
				$result = 'newest' === $query['sort'] ? -$result : $result;
				return 0 !== $result ? $result : ( $left['id'] <=> $right['id'] );
			}
		);
		$total = count( $rows );
		$pages = max( 1, (int) ceil( $total / $attributes['per_page'] ) );
		$page  = min( $query['page'], $pages );
		$rows  = array_slice( $rows, ( $page - 1 ) * $attributes['per_page'], $attributes['per_page'] );
		/* translators: %d: actual authorized matching files. */
		$html .= '<p class="vwv-public-count">' . esc_html( sprintf( _n( '%d file', '%d files', $total, 'vaultweave' ), $total ) ) . '</p>';
		if ( ! $rows ) {
			return $html . '<p class="vwv-public-empty">' . esc_html__( 'No files match your access and filters. Try another search or ask the file owner for access.', 'vaultweave' ) . '</p>';
		}
		if ( $native_route && $search['hits'] ) {
			foreach ( $rows as $key => $row ) {
				if ( isset( $search['hits'][ $row['id'] ] ) ) {
					$rows[ $key ]['index_hit'] = $search['hits'][ $row['id'] ];
				}
			}
		}
		$html .= '<div class="vwv-public-results vwv-public-' . esc_attr( $mode ) . '">';
		if ( 'table' === $mode ) {
			$html .= '<table><caption>' . esc_html__( 'Available files', 'vaultweave' ) . '</caption><thead><tr><th scope="col">' . esc_html__( 'File', 'vaultweave' ) . '</th>';
			if ( $document_columns ) {
				$html .= '<th scope="col">' . esc_html__( 'File type', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Size', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Document fields', 'vaultweave' ) . '</th>';
			}
			$html .= '<th scope="col">' . esc_html__( 'Date', 'vaultweave' ) . '</th><th scope="col">' . esc_html__( 'Access', 'vaultweave' ) . '</th></tr></thead><tbody>';
		}
		if ( 'tree' === $mode ) {
			$html .= self::vwv_tree( $rows, $instance, 'my_files' === $view, $navigation );
		} else {
			foreach ( $rows as $row ) {
				$item = 'my_files' === $view ? self::vwv_owner_card( $row, $instance, $navigation ) : self::vwv_card( $row, $instance, $navigation, ! $document_columns );
				if ( 'my_files' === $view ) {
					$item .= self::vwv_management( $row['id'], $instance . '_' . $row['id'] );
				}
				$cells = $document_columns ? self::vwv_library_cells( $row, $field_labels ) : '';
				$html .= 'table' === $mode ? '<tr><td>' . $item . '</td>' . $cells . '<td>' . esc_html( $row['date'] ) . '</td><td>' . esc_html( self::vwv_status_label( $row['status'] ) ) . '</td></tr>' : '<div class="vwv-public-card">' . $item . '</div>';
			}
		}
		$html .= ( 'table' === $mode ? '</tbody></table>' : '' ) . '</div><nav class="vwv-public-pagination" aria-label="' . esc_attr__( 'Library pages', 'vaultweave' ) . '">';
		foreach ( array(
			$page - 1 => __( 'Previous', 'vaultweave' ),
			$page + 1 => __( 'Next', 'vaultweave' ),
		) as $target => $label ) {
			if ( $target > 0 && $target <= $pages ) {
				$next         = $query;
				$next['page'] = $target;
				$html        .= '<a class="vwv-public-button vwv-public-secondary" href="' . esc_url( add_query_arg( $instance, $native_route ? urlencode_deep( $next ) : $next, $navigation ) . '#' . $instance ) . '">' . esc_html( $label ) . '</a>';
			}
		}
		/* translators: 1: current page, 2: authorized result pages. */
		return $html . '<span>' . esc_html( sprintf( __( 'Page %1$d of %2$d', 'vaultweave' ), $page, $pages ) ) . '</span></nav>';
	}

	/**
	 * Groups the current authorized page into a native expandable category tree.
	 *
	 * Parents appear only when already present among admitted rows; hidden facets never appear.
	 *
	 * @since 1.0.0
	 * @param array  $rows Authorized page rows.
	 * @param string $instance Component identifier.
	 * @param bool   $own Whether actual owner management is shown.
	 * @param string $navigation Validated listing route and sibling filters.
	 * @return string Safe category tree or explicit depth failure.
	 */
	private static function vwv_tree( array $rows, $instance, $own, string $navigation ) {
		$nodes = array();
		foreach ( $rows as $row ) {
			foreach ( $row['categories'] as $term ) {
				$nodes[ $term['id'] ] = array(
					'name'    => $term['name'],
					'parent'  => 0,
					'rows'    => array(),
					'aliases' => array(),
				);
			}
		}
		$resolved = array();
		foreach ( array_keys( $nodes ) as $id ) {
			for ( $depth = 0; $id && ! isset( $resolved[ $id ] ); ++$depth ) {
				if ( 16 <= $depth ) {
					return self::vwv_notice( __( 'This category tree is too deep to display. Use a list or table view.', 'vaultweave' ) );
				}
				$term = get_term( $id, 'vwv_category' );
				if ( ! $term instanceof WP_Term ) {
					break;
				}
				$nodes[ $id ]           = $nodes[ $id ] ?? array(
					'name'    => $term->name,
					'parent'  => 0,
					'rows'    => array(),
					'aliases' => array(),
				);
				$nodes[ $id ]['parent'] = $term->parent;
				$resolved[ $id ]        = true;
				$id                     = $term->parent;
			}
		}
		foreach ( $nodes as $id => $node ) {
			if ( ! isset( $nodes[ $node['parent'] ] ) ) {
				$nodes[ $id ]['parent'] = 0;
			}
		}
		foreach ( $nodes as $id => $node ) {
			$trail  = array( $id );
			$parent = $node['parent'];
			while ( $parent ) {
				if ( count( $trail ) >= 16 ) {
					return self::vwv_notice( __( 'This category tree is too deep to display. Use a list or table view.', 'vaultweave' ) );
				}
				if ( in_array( $parent, $trail, true ) ) {
					$nodes[ $id ]['parent'] = 0;
					break;
				}
				$trail[] = $parent;
				$parent  = $nodes[ $parent ]['parent'];
			}
		}
		foreach ( $rows as $row ) {
			$id = $row['categories'][0]['id'] ?? 0;
			if ( ! isset( $nodes[ $id ] ) ) {
				$nodes[0] = $nodes[0] ?? array(
					'name'    => __( 'Files without a category', 'vaultweave' ),
					'parent'  => -1,
					'rows'    => array(),
					'aliases' => array(),
				);
			}
			$nodes[ $id ]['rows'][] = $row;
			foreach ( array_slice( $row['categories'], 1 ) as $category ) {
				$nodes[ $category['id'] ]['aliases'][] = array(
					'id'    => $row['id'],
					'title' => $row['title'],
				);
			}
		}
		return self::vwv_tree_branch( $nodes, 0, $instance, $own, $navigation );
	}

	/**
	 * Renders bounded authorized tree nodes with native keyboard-operable details.
	 *
	 * @since 1.0.0
	 * @param array  $nodes Validated acyclic admitted category nodes.
	 * @param int    $parent_id Current parent, zero at the root.
	 * @param string $instance Component identifier.
	 * @param bool   $own Whether actual owner forms are included.
	 * @param string $navigation Validated listing route and sibling filters.
	 * @return string Safe tree branch.
	 */
	private static function vwv_tree_branch( array $nodes, $parent_id, $instance, $own, string $navigation ) {
		$html = '<ul class="vwv-public-tree-items">';
		foreach ( $nodes as $id => $node ) {
			if ( ( 0 === $id && 0 !== $parent_id ) || ( 0 !== $id && $node['parent'] !== $parent_id ) ) {
				continue;
			}
			$html .= '<li><details class="vwv-public-panel" open><summary>' . esc_html( $node['name'] ) . '</summary>';
			foreach ( $node['rows'] as $row ) {
				$item  = $own ? self::vwv_owner_card( $row, $instance, $navigation ) : self::vwv_card( $row, $instance, $navigation );
				$html .= '<div class="vwv-public-card">' . $item . ( $own ? self::vwv_management( $row['id'], $instance . '_' . $row['id'] ) : '' ) . '</div>';
			}
			foreach ( $node['aliases'] as $alias ) {
				$route = add_query_arg( $instance . '_file', $alias['id'], $navigation );
				$html .= '<p><a href="' . esc_url( $route . '#' . $instance ) . '">' . esc_html( $alias['title'] ) . '</a></p>';
			}
			if ( 0 !== $id ) {
				$html .= self::vwv_tree_branch( $nodes, $id, $instance, $own, $navigation );
			}
			$html .= '</details></li>';
		}
		return $html . '</ul>';
	}

	/**
	 * Derives shared labels for field filters and Library table cells.
	 *
	 * @since 1.0.0
	 * @param array $rows Already authorized and scoped display rows.
	 * @return array Field labels indexed by key in filter order.
	 */
	private static function vwv_field_labels( array $rows ): array {
		$labels = array();
		foreach ( $rows as $row ) {
			foreach ( $row['facets'] ?? array() as $key => $facet ) {
				$label          = '' === $facet['label'] ? $key : $facet['label'];
				$labels[ $key ] = ( $labels[ $key ] ?? $label ) === $label ? $label : $key;
			}
		}
		ksort( $labels, SORT_STRING );
		return $labels;
	}

	/**
	 * Renders the file facts and approved fields for a Library table row.
	 *
	 * @since 1.0.0
	 * @param array $row Current authorized display row.
	 * @param array $field_labels Labels shared with the Library filter.
	 * @return string Escaped table cells.
	 */
	private static function vwv_library_cells( array $row, array $field_labels ): string {
		$file   = $row['file_details'];
		$type   = $file['type'] ?? '';
		$size   = isset( $file['size'] ) ? size_format( $file['size'] ) : '';
		$fields = '';
		foreach ( array_intersect_key( $row['metadata'], $row['facets'] ) as $key => $value ) {
			$display = is_bool( $value ) ? ( $value ? 'true' : 'false' ) : $value;
			$fields .= '<dt>' . esc_html( $field_labels[ $key ] ) . '</dt><dd>' . esc_html( $display ) . '</dd>';
		}
		return '<td>' . esc_html( $type ) . '</td><td>' . esc_html( $size ) . '</td><td>' . ( '' === $fields ? '' : '<dl class="vwv-public-metadata">' . $fields . '</dl>' ) . '</td>';
	}

	/**
	 * Renders only facets derived from admitted display rows.
	 *
	 * @since 1.0.0
	 * @param array      $rows Safe scoped rows.
	 * @param array      $query Current typed filter state.
	 * @param string     $instance Unique component identifier.
	 * @param bool       $standalone Whether to render only the search field.
	 * @param string     $action Validated canonical form route.
	 * @param array|null $field_labels Shared field labels, if already derived by the listing.
	 * @return string Search and filter form.
	 */
	private static function vwv_filters( array $rows, array $query, $instance, bool $standalone, string $action, ?array $field_labels = null ) {
		$html  = '<form class="vwv-public-filters" method="get" action="' . esc_url( $action ) . '#' . esc_attr( $instance ) . '">';
		$route = array();
		parse_str( (string) wp_parse_url( $action, PHP_URL_QUERY ), $route );
		foreach ( $route as $name => $value ) {
			if ( is_string( $value ) ) {
				$html .= '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
			}
		}
		$html  .= self::vwv_other_queries( $instance );
		$html  .= self::vwv_field( $instance . '_q', $instance . '[q]', __( 'Search files', 'vaultweave' ), $query['q'], 'search' );
		$submit = '<button class="vwv-public-button" type="submit">' . esc_html__( 'Search files', 'vaultweave' ) . '</button></form>';
		if ( $standalone ) {
			return $html . $submit;
		}
		foreach ( array(
			'from' => __( 'From date', 'vaultweave' ),
			'to'   => __( 'To date', 'vaultweave' ),
		) as $key => $label ) {
			$html .= self::vwv_field( $instance . '_' . $key, $instance . '[' . $key . ']', $label, $query[ $key ], 'date' );
		}
		$facets = array(
			'field'    => array( '' => __( 'All metadata fields', 'vaultweave' ) ) + ( $field_labels ?? self::vwv_field_labels( $rows ) ),
			'category' => array( '0' => __( 'All categories', 'vaultweave' ) ),
			'tag'      => array( '0' => __( 'All tags', 'vaultweave' ) ),
			'year'     => array( '' => __( 'All years', 'vaultweave' ) ),
			'sort'     => array(
				'title'  => __( 'Name', 'vaultweave' ),
				'newest' => __( 'Newest first', 'vaultweave' ),
				'oldest' => __( 'Oldest first', 'vaultweave' ),
			),
		);
		foreach ( $rows as $row ) {
			foreach ( array(
				'categories' => 'category',
				'tags'       => 'tag',
			) as $field => $key ) {
				foreach ( $row[ $field ] as $term ) {
					$facets[ $key ][ $term['id'] ] = $term['name'];
				}
			}
			$facets['year'][ substr( $row['date'], 0, 4 ) ] = substr( $row['date'], 0, 4 );
		}

		$labels = array(
			'field'    => __( 'Metadata field', 'vaultweave' ),
			'category' => __( 'Category', 'vaultweave' ),
			'tag'      => __( 'Tag', 'vaultweave' ),
			'year'     => __( 'Year', 'vaultweave' ),
			'sort'     => __( 'Sort files', 'vaultweave' ),
		);
		foreach ( $facets as $key => $options ) {
			$html .= '<div class="vwv-public-field"><label for="' . esc_attr( $instance . '_' . $key ) . '">' . esc_html( $labels[ $key ] ) . '</label><select id="' . esc_attr( $instance . '_' . $key ) . '" name="' . esc_attr( $instance . '[' . $key . ']' ) . '">';
			foreach ( $options as $value => $label ) {
				$html .= '<option value="' . esc_attr( $value ) . '"' . selected( (string) $query[ $key ], (string) $value, false ) . '>' . esc_html( $label ) . '</option>';
			}
			$html .= '</select></div>';
			if ( 'field' === $key ) {
				$html .= self::vwv_field( $instance . '_value', $instance . '[value]', __( 'Metadata value', 'vaultweave' ), $query['value'], 'text' );
			}
		}
		return $html . $submit;
	}

	/**
	 * Resolves the public singular mount's own native URL.
	 *
	 * @since 1.0.0
	 * @return string Valid local destination without raw request parameters.
	 */
	private static function vwv_listing_permalink(): string {
		$mount = get_queried_object();
		if ( ! is_singular() || ! $mount instanceof WP_Post || 'publish' !== $mount->post_status || ! is_post_publicly_viewable( $mount ) ) {
			$permalink = get_permalink();
			return self::vwv_return_url( $permalink ? $permalink : home_url( '/' ) );
		}

		$home      = home_url( '/' );
		$site      = wp_parse_url( $home );
		$permalink = get_permalink( $mount );
		$parts     = is_string( $permalink ) ? wp_parse_url( $permalink ) : false;
		if ( ! is_array( $site ) || ! is_array( $parts ) || empty( $site['host'] ) || empty( $parts['host'] )
			|| ! in_array( $site['scheme'] ?? '', array( 'http', 'https' ), true ) || ( $parts['scheme'] ?? '' ) !== $site['scheme']
			|| strtolower( $parts['host'] ) !== strtolower( $site['host'] ) || isset( $parts['user'] ) || isset( $parts['pass'] )
			|| preg_match( '/[\x00-\x20]/', $permalink ) ) {
			return $home;
		}

		$default_port = 'https' === $site['scheme'] ? 443 : 80;
		$path         = $parts['path'] ?? '/';
		$decoded      = rawurldecode( $path );
		if ( ( $parts['port'] ?? $default_port ) !== ( $site['port'] ?? $default_port )
			|| str_contains( $decoded, '..' ) || str_contains( $decoded, '\\' ) || preg_match( '/[\x00-\x20]/', $decoded )
			|| preg_match( '#/(?:wp-admin|wp-login\.php)(?:/|$)#i', $decoded ) ) {
			return $home;
		}

		$base  = $site['scheme'] . '://' . $site['host'] . ( isset( $site['port'] ) ? ':' . $site['port'] : '' ) . $path;
		$query = array();
		parse_str( $parts['query'] ?? '', $query );
		$route = self::vwv_listing_route_query( $mount, $query );
		if ( $route ) {
			return $base . '?' . http_build_query( $route, '', '&', PHP_QUERY_RFC3986 );
		}

		return ( $base === $home || url_to_postid( $base ) === $mount->ID ) ? $base : $home;
	}

	/**
	 * Accepts only native routing fields explained by the current canonical mount.
	 *
	 * @since 1.0.0
	 * @param WP_Post $mount Current public singular post, page, or custom post.
	 * @param array   $query Decoded canonical permalink fields.
	 * @return array Trusted scalar route fields.
	 */
	private static function vwv_listing_route_query( WP_Post $mount, array $query ): array {
		$id_key = match ( $mount->post_type ) {
			'page'       => 'page_id',
			'attachment' => 'attachment_id',
			default      => 'p',
		};
		if ( ( $query[ $id_key ] ?? null ) === (string) $mount->ID ) {
			if ( 'p' !== $id_key || 'post' === $mount->post_type ) {
				return array( $id_key => $mount->ID );
			}
			if ( ( $query['post_type'] ?? null ) === $mount->post_type ) {
				return array(
					'post_type' => $mount->post_type,
					'p'         => $mount->ID,
				);
			}
		}

		$type = get_post_type_object( $mount->post_type );
		if ( ! $type || ! is_string( $type->query_var ) || ! preg_match( '/^[a-z0-9_-]+$/D', $type->query_var ) || str_starts_with( $type->query_var, 'vwv_public_' ) ) {
			return array();
		}
		$slug = $type->hierarchical ? get_page_uri( $mount ) : $mount->post_name;
		if ( ! is_string( $slug ) || '' === $slug || ( $query[ $type->query_var ] ?? null ) !== rawurldecode( $slug ) ) {
			return array();
		}
		return array( $type->query_var => rawurldecode( $slug ) );
	}

	/**
	 * Reads only independently validated component state from the current request.
	 *
	 * @since 1.0.0
	 * @return array Typed display filters by component.
	 */
	private static function vwv_listing_queries(): array {
		$input   = filter_input_array( INPUT_GET, FILTER_UNSAFE_RAW );
		$queries = array();
		foreach ( is_array( $input ) ? $input : array() as $key => $values ) {
			if ( ! is_string( $key ) || ! preg_match( '/^vwv_public_[1-9][0-9]{0,3}$/D', $key ) || ! is_array( $values ) ) {
				continue;
			}
			$query = self::vwv_query( $values );
			if ( ! is_wp_error( $query ) ) {
				$queries[ $key ] = $query;
			}
		}
		return $queries;
	}

	/**
	 * Preserves other independently validated component filters across a native GET submission.
	 *
	 * @since 1.0.0
	 * @param string $instance Current component query key.
	 * @return string Escaped hidden display filters; no authority or secret fields.
	 */
	private static function vwv_other_queries( $instance ) {
		$html = '';
		foreach ( self::vwv_listing_queries() as $key => $query ) {
			if ( $key === $instance ) {
				continue;
			}
			foreach ( $query as $name => $value ) {
				$html .= '<input type="hidden" name="' . esc_attr( $key . '[' . $name . ']' ) . '" value="' . esc_attr( $value ) . '">';
			}
		}
		return $html;
	}

	/**
	 * Composes a fixed public surface from its current authorized file choice.
	 *
	 * The existing renderer rechecks metadata and byte access. No grant, sealed
	 * context, recipient identity or package-parent byte route is manufactured.
	 *
	 * @since 1.0.0
	 * @param array       $row Existing Policy-safe current file view model.
	 * @param string      $instance Unique component identifier.
	 * @param string      $kind Fixed link or page kind selected only by this class.
	 * @param string|null $navigation Validated listing route, if this comes from a listing.
	 * @param bool        $include_metadata Whether to include the legacy field summary.
	 * @param array       $context Current server-derived account checks for regular file detail.
	 * @return string|WP_Error Safe summary or an unavailable selected presentation.
	 */
	private static function vwv_template_summary( array $row, $instance, $kind, ?string $navigation = null, bool $include_metadata = true, array $context = array() ) {
		if ( ! in_array( $kind, array( 'link', 'page' ), true ) || ! is_int( $row['id'] ?? null ) || $row['id'] < 1 || ! is_callable( array( 'VWV_Template_Runtime', 'vwv_render' ) ) || ! is_callable( array( 'VWV_Templates', 'vwv_allowed_html' ) ) ) {
			return self::vwv_error( 'template_unavailable' );
		}
		$record = VWV_Store::vwv_record( $row['id'] );
		if ( is_wp_error( $record ) ) {
			return $record;
		}
		$user      = get_current_user_id();
		$package   = isset( $record['integration']['package'] );
		$settings  = $package ? null : VWV_File_Services::vwv_settings( $row['id'] );
		$can_offer = $context || true === ( $row['actions']['download'] ?? false );
		$download  = ! $package && ! is_wp_error( $settings ) && ! $settings['view_only'] && $can_offer && true === VWV_Policy::vwv_check( $row['id'], $user, $context );
		$rendered  = VWV_Template_Runtime::vwv_render(
			$kind,
			$row['id'],
			$user,
			static function ( $file, $viewer, $surface ) use ( $row, $user, $kind, $download, $context ) {
				if ( $file !== $row['id'] || $viewer !== $user || $surface !== $kind ) {
					return self::vwv_error( 'template_subject' );
				}
				return array(
					'context' => $context,
					'url'     => $download ? VWV_Delivery::vwv_url( $file ) : '',
				);
			}
		);
		if ( is_wp_error( $rendered ) ) {
			return $rendered;
		}
		wp_enqueue_style( 'vwv-templates', VWV_URL . 'assets/css/templates.css', array(), VWV_VERSION );
		$url  = add_query_arg( $instance . '_file', $row['id'], $navigation ?? self::vwv_return_url() );
		$html = wp_kses( $rendered, VWV_Templates::vwv_allowed_html() ) . '<p class="vwv-public-status">' . esc_html( self::vwv_status_label( $row['status'] ) ) . '</p>';
		if ( 'link' === $kind ) {
			$html .= '<div class="vwv-public-description">' . wp_kses_post( $row['description'] ) . '</div>';
		}
		if ( $include_metadata ) {
			$html .= '<dl class="vwv-public-metadata">';
			foreach ( $row['metadata'] as $name => $value ) {
				$html .= '<dt>' . esc_html( $name ) . '</dt><dd>' . esc_html( is_bool( $value ) ? ( $value ? __( 'Yes', 'vaultweave' ) : __( 'No', 'vaultweave' ) ) : $value ) . '</dd>';
			}
			$html .= '</dl>';
		}
		$html .= '<a class="vwv-public-detail" href="' . esc_url( $url . '#' . $instance ) . '">' . esc_html__( 'File details', 'vaultweave' ) . '</a>';
		if ( $package ) {
			$html .= '<p class="vwv-public-help">' . esc_html__( 'Open file details to choose package files and complete their individual access checks.', 'vaultweave' ) . '</p>';
		} elseif ( is_array( $settings ) && $settings['view_only'] ) {
			$html .= '<p class="vwv-public-help">' . esc_html__( 'Downloads are disabled for this file.', 'vaultweave' ) . '</p>';
		} elseif ( ! $download ) {
			$html .= '<p class="vwv-public-help">' . esc_html__( 'Downloading requires the current access rules. Contact the file owner if you need access.', 'vaultweave' ) . '</p>';
		}
		return $html;
	}

	/**
	 * Renders a safe file summary and controlled route without disclosing storage.
	 *
	 * @since 1.0.0
	 * @param array  $row Current safe DTO.
	 * @param string $instance Unique component identifier.
	 * @param string $navigation Validated listing route and sibling filters.
	 * @param bool   $include_metadata Whether to include the legacy field summary.
	 * @return string Safe summary.
	 */
	private static function vwv_card( array $row, $instance, string $navigation, bool $include_metadata = true ) {
		$summary = self::vwv_template_summary( $row, $instance, 'link', $navigation, $include_metadata );
		if ( is_wp_error( $summary ) ) {
			return self::vwv_notice( __( 'The file presentation is unavailable. Reload this page or contact the file owner.', 'vaultweave' ) );
		}
		if ( ! isset( $row['index_hit'] ) ) {
			return $summary;
		}

		$hit      = $row['index_hit'];
		$summary .= '<p class="vwv-public-snippet">' . esc_html( $hit['snippet'] ) . '</p>';
		if ( $hit['page'] > 0 ) {
			$record = VWV_Store::vwv_record( $row['id'] );
			if ( ! is_wp_error( $record ) && ! isset( $record['integration']['package'] ) ) {
				$target = add_query_arg(
					array(
						$instance . '_file'     => $row['id'],
						$instance . '_pdf_page' => $hit['page'],
						$instance . '_pdf_term' => rawurlencode( $hit['term'] ),
					),
					$navigation
				);
				/* translators: %d: one-based matching PDF page number. */
				$summary .= '<p><a href="' . esc_url( $target . '#' . $instance ) . '">' . esc_html( sprintf( __( 'Matching PDF page %d', 'vaultweave' ), $hit['page'] ) ) . '</a></p>';
			}
		}
		return $summary;
	}

	/**
	 * Renders a private pending summary for the current owner in My files.
	 *
	 * @since 1.0.0
	 * @param array  $row Current owner-scoped display row.
	 * @param string $instance Unique component identifier.
	 * @param string $navigation Same-origin canonical destination for ordinary protected items.
	 * @return string Safe owner summary.
	 */
	private static function vwv_owner_card( array $row, $instance, string $navigation ) {
		if ( 'pending_review' !== $row['status'] ) {
			return self::vwv_card( $row, $instance, $navigation );
		}
		$record = self::vwv_owned( $row['id'] );
		if ( is_wp_error( $record ) || 'pending_review' !== $record['status'] ) {
			return '';
		}
		return '<h3>' . esc_html( $record['title'] ) . '</h3><p class="vwv-public-status">' . esc_html( self::vwv_status_label( $record['status'] ) ) . '</p>';
	}

	/**
	 * Renders actual file detail and access-aware retained version metadata.
	 *
	 * @since 1.0.0
	 * @param int         $id Selected native file.
	 * @param string      $instance Unique component identifier.
	 * @param bool        $fixed_file_shortcode Whether this came from the native fixed file shortcode.
	 * @param int         $category Configured category scope for a listing's detail.
	 * @param string|null $navigation Validated Library or Search route, if applicable.
	 * @return string Safe detail or nondisclosing unavailable state.
	 */
	private static function vwv_detail( $id, $instance, bool $fixed_file_shortcode = false, int $category = 0, ?string $navigation = null ) {
		$unavailable = __( 'This file is unavailable.', 'vaultweave' );
		if ( $category && true !== is_object_in_term( $id, 'vwv_category', $category ) ) {
			return self::vwv_notice( $unavailable );
		}
		if ( is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_access' ) ) && is_wp_error( VWV_Commerce_Runtime::vwv_prepare_access( array( $id ) ) ) ) {
			return self::vwv_notice( null === $navigation ? __( 'Current purchase access could not be checked. Try again or contact the file owner.', 'vaultweave' ) : $unavailable );
		}
		$row = VWV_Policy::vwv_public_record( $id, get_current_user_id() );
		if ( is_wp_error( $row ) || ! self::vwv_in_library_scope( $row, $category ) ) {
			$notice = self::vwv_notice( $unavailable );
			return $fixed_file_shortcode && ! get_current_user_id() ? $notice . self::vwv_detail_login_link() : $notice;
		}
		$record  = VWV_Store::vwv_record( $id );
		$package = ! is_wp_error( $record ) && isset( $record['integration']['package'] );
		$user    = get_current_user_id();
		$access  = ! $package && ! is_wp_error( $record ) ? self::vwv_detail_access( $id, $user ) : array(
			'context'     => array(),
			'pending'     => false,
			'show_checks' => false,
		);
		$html    = self::vwv_template_summary( $row, $instance, 'page', $navigation, true, $access['context'] );
		if ( is_wp_error( $html ) ) {
			return self::vwv_notice( __( 'The file presentation is unavailable. Reload this page or contact the file owner.', 'vaultweave' ) );
		}
		if ( is_callable( array( 'VWV_Audience_UI', 'vwv_render' ) ) ) {
			$audience_state = VWV_Admission::vwv_read();
			if ( ! is_wp_error( $audience_state ) && isset( $audience_state['audience_ui']['definitions'][ $id ] ) ) {
				$consent = VWV_Audience_UI::vwv_render( (int) $id );
				$html   .= is_wp_error( $consent ) ? self::vwv_notice( __( 'Email consent is currently unavailable. Reload this page or contact the file owner.', 'vaultweave' ) ) : $consent;
			}
		}
		$password_form = '';
		if ( $package ) {
			$html .= is_callable( array( 'VWV_Package_Host', 'vwv_render_downloads' ) ) ? VWV_Package_Host::vwv_render_downloads( $id ) : self::vwv_notice( __( 'Package downloads are currently unavailable.', 'vaultweave' ) );
		} elseif ( ! is_wp_error( $record ) ) {
			if ( $access['show_checks'] ) {
				$return = self::vwv_return_url( add_query_arg( $instance . '_file', $id, $navigation ?? self::vwv_return_url() ) );
				$html  .= VWV_Access_UI::vwv_render_detail( $id, $access['pending'] ? $return : null, $return );
			}
			$password_form = self::vwv_password_form( $id, $instance );
			$html         .= $password_form;
		}
		$permission = ! $package && ! is_wp_error( $record ) ? VWV_Policy::vwv_check( $id, $user, $access['context'] ) : null;
		if ( true === $permission ) {
			$settings = VWV_File_Services::vwv_settings( $id );
			$download = ! is_wp_error( $settings ) && ! $settings['view_only'];
			if ( null !== $navigation && ! is_wp_error( $settings ) ) {
				$html .= self::vwv_pdf_hit_action( $id, $instance );
			}
			$html .= '<details class="vwv-public-panel"><summary>' . esc_html__( 'Version history', 'vaultweave' ) . '</summary><ul>';
			foreach ( array_reverse( $record['versions'] ?? array(), true ) as $version => $entry ) {
				if ( ! is_string( $version ) || ! preg_match( '/^[a-f0-9]{24}$/D', $version ) || ! is_int( $entry['created'] ?? null ) || ! is_string( $entry['notes'] ?? null ) ) {
					continue;
				}
				$html .= '<li><strong>' . esc_html( wp_date( 'Y-m-d H:i', $entry['created'] ) ) . '</strong><p>' . esc_html( $entry['notes'] ) . '</p>';
				if ( $download ) {
					$html .= '<a rel="nofollow" href="' . esc_url( VWV_Delivery::vwv_url( $id, array( 'version' => $version ) ) ) . '">' . esc_html__( 'Download version', 'vaultweave' ) . '</a>';
				}
				$html .= '</li>';
			}
			$html .= '</ul></details>';
		} elseif ( '' === $password_form && false === ( $row['actions']['download'] ?? null ) && is_wp_error( $permission ) ) {
			$html .= self::vwv_denial_help( $permission, $instance );
		}
		if ( ! is_wp_error( self::vwv_owned( $id ) ) ) {
			$html .= self::vwv_management( $id, $instance . '_manage' );
		}
		if ( get_current_user_id() ) {
			$html .= is_callable( array( 'VWV_Reader', 'vwv_render' ) ) && is_callable( array( 'VWV_Reader', 'vwv_allowed_html' ) ) ? VWV_Reader::vwv_render( 'file', array( 'id' => $id ) ) : self::vwv_notice( __( 'Reader preferences are currently unavailable.', 'vaultweave' ) );
		}
		return $html;
	}

	/**
	 * Resolves the current account gate claims for an ordinary file detail.
	 *
	 * @since 1.0.0
	 * @param int $id Current file ID.
	 * @param int $user Signed-in reader ID.
	 * @return array Current verified gate context, outstanding terms and whether access checks can be shown.
	 */
	private static function vwv_detail_access( int $id, int $user ): array {
		$empty = array(
			'context'     => array(),
			'pending'     => false,
			'show_checks' => false,
		);
		if ( ! $user || ! is_ssl() || '' === wp_get_session_token() ) {
			return $empty;
		}
		$permission = VWV_Policy::vwv_check( $id, $user );
		if ( ! is_wp_error( $permission ) || ! in_array( $permission->get_error_code(), array( 'vwv_policy_terms', 'vwv_policy_password', 'vwv_policy_factor', 'vwv_policy_form' ), true ) ) {
			return $empty;
		}
		$state = VWV_Admission::vwv_read();
		if ( is_wp_error( $state ) ) {
			return $empty;
		}
		$empty['show_checks'] = true;
		$claims               = VWV_Access_UI::vwv_claims( $id, $user );
		$context              = is_wp_error( $claims ) ? $claims : VWV_Policy::vwv_context( $id, $user, $claims );
		if ( is_wp_error( $context ) ) {
			return $empty;
		}
		$terms = VWV_Policy::vwv_requirements( $state, $id, 'terms' );
		return array(
			'context'     => $context,
			'pending'     => is_array( $terms ) && (bool) array_diff_assoc( $terms, $claims['terms'] ),
			'show_checks' => true,
		);
	}

	/**
	 * Offers the current matching PDF page within an authorized Library or Search detail.
	 *
	 * @since 1.0.0
	 * @param int    $id       Current authorized file.
	 * @param string $instance Selected component's independent query key.
	 * @return string Authorized native viewer action or an empty string.
	 */
	private static function vwv_pdf_hit_action( int $id, string $instance ): string {
		$term = filter_input( INPUT_GET, $instance . '_pdf_term', FILTER_UNSAFE_RAW );
		if ( ! self::vwv_valid_search_term( $term ) ) {
			return '';
		}
		$page = self::vwv_integer( filter_input( INPUT_GET, $instance . '_pdf_page', FILTER_UNSAFE_RAW ), 1, self::VWV_PDF_PAGE_LIMIT );
		if ( is_wp_error( $page ) ) {
			return '';
		}
		$identity = VWV_File_Runtime::vwv_identity( $id );
		if ( is_wp_error( $identity ) || 'application/pdf' !== $identity['mime'] ) {
			return '';
		}
		$hits = VWV_Documents::vwv_search( $term, array( $id ), get_current_user_id() );
		if ( is_wp_error( $hits ) ) {
			return '';
		}
		foreach ( $hits as $hit ) {
			if ( $id !== $hit['id'] || 'pdf_page' !== $hit['location_kind'] || $page !== $hit['page'] ) {
				continue;
			}
			if ( VWV_File_Runtime::vwv_identity( $id ) !== $identity ) {
				return '';
			}
			$target = VWV_File_Services::vwv_viewer_url( $id, $identity['version'], $identity['id'] ) . '#page=' . $page;
			/* translators: %d: one-based matching PDF page number. */
			return '<p><a href="' . esc_url( $target ) . '" rel="nofollow noreferrer">' . esc_html( sprintf( __( 'Open PDF at page %d', 'vaultweave' ), $page ) ) . '</a></p>';
		}
		return '';
	}

	/**
	 * Offers access help after a visible file fails an audience rule.
	 *
	 * Checkout also enforces audience rules. Operational failures and other access
	 * steps keep their existing presentation.
	 *
	 * @since 1.0.0
	 * @param WP_Error $permission Actual ordinary download permission result.
	 * @param string   $instance   Unique file component ID.
	 * @return string Generic access help or an empty string.
	 */
	private static function vwv_denial_help( WP_Error $permission, string $instance ): string {
		if ( 'vwv_policy_audience' !== $permission->get_error_code() || ! is_singular( 'page' ) ) {
			return '';
		}

		$page_id = VWV_Store::vwv_settings()['denial_page'];
		if ( ! is_int( $page_id ) || $page_id < 1 || get_queried_object_id() === $page_id ) {
			return '';
		}
		$page = get_post( $page_id );
		if ( ! $page instanceof WP_Post || $page_id !== $page->ID || 'page' !== $page->post_type || 'publish' !== $page->post_status || '' !== $page->post_password ) {
			return '';
		}
		$url = get_permalink( $page );
		if ( ! is_string( $url ) || '' === $url || self::vwv_return_url( $url ) !== $url || url_to_postid( $url ) !== $page_id ) {
			return '';
		}
		$query       = wp_parse_url( $url, PHP_URL_QUERY );
		$plain_query = 'page_id=' . $page_id;
		if ( null !== $query && $plain_query !== $query ) {
			return '';
		}

		$title_id = esc_attr( $instance . '_denial_title' );
		$body_id  = esc_attr( $instance . '_denial_body' );
		$link     = esc_url( $url );
		return '<a href="' . $link . '" rel="noreferrer" data-vwv-denial-help>' . esc_html__( 'Access help', 'vaultweave' ) . '</a>'
			. '<dialog class="vwv-public-panel vwv-public-denial" aria-labelledby="' . $title_id . '" aria-describedby="' . $body_id . '" data-vwv-denial-dialog>'
			. '<h3 id="' . $title_id . '">' . esc_html__( 'Download unavailable', 'vaultweave' ) . '</h3>'
			. '<p id="' . $body_id . '">' . esc_html__( 'Contact the site owner if you need access.', 'vaultweave' ) . '</p>'
			. '<p><a href="' . $link . '" rel="noreferrer">' . esc_html__( 'Open the access help page', 'vaultweave' ) . '</a></p>'
			. '<button type="button" class="vwv-public-button" data-vwv-denial-close autofocus>' . esc_html__( 'Close', 'vaultweave' ) . '</button></dialog>';
	}

	/**
	 * Links guests back to the exact published detail through native sign-in.
	 *
	 * @since 1.0.0
	 * @return string Generic login link when the canonical return is available.
	 */
	private static function vwv_detail_login_link(): string {
		$page = get_queried_object();
		if ( ! is_singular( 'page' ) || ! $page instanceof WP_Post || 'page' !== $page->post_type || 'publish' !== $page->post_status || get_the_ID() !== $page->ID || ! has_shortcode( $page->post_content, 'vaultweave_file' ) ) {
			return '';
		}

		$return = get_permalink( $page );
		if ( ! is_string( $return ) || '' === $return || self::vwv_return_url( $return ) !== $return || url_to_postid( $return ) !== $page->ID ) {
			return '';
		}

		$login = wp_login_url( $return );
		if ( ! is_string( $login ) || remove_query_arg( 'redirect_to', $login ) !== site_url( 'wp-login.php', 'login' ) ) {
			return '';
		}
		$query = wp_parse_url( $login, PHP_URL_QUERY );
		parse_str( is_string( $query ) ? $query : '', $arguments );
		if ( ( $arguments['redirect_to'] ?? null ) !== $return ) {
			return '';
		}

		return '<p><a class="vwv-public-button" href="' . esc_url( $login ) . '">' . esc_html__( 'Sign in', 'vaultweave' ) . '</a></p>';
	}

	/**
	 * Renders a native protected download form for a visible ordinary file.
	 *
	 * @since 1.0.0
	 * @param int    $id Exact protected file ID.
	 * @param string $instance Unique file component ID.
	 * @return string Empty when password entry is unavailable.
	 */
	private static function vwv_password_form( int $id, string $instance ): string {
		if ( ! is_ssl() || ! get_current_user_id() || '' === wp_get_session_token() ) {
			return '';
		}
		$scopes = VWV_Policy::vwv_password_scopes( $id );
		if ( ! is_array( $scopes ) || ! $scopes ) {
			return '';
		}

		$fields = array();
		foreach ( $scopes as $scope ) {
			if ( ! is_string( $scope ) || isset( $fields[ $scope ] ) ) {
				return '';
			}
			if ( 'global' === $scope ) {
				$label = __( 'Site access password', 'vaultweave' );
			} elseif ( 'file:' . $id === $scope ) {
				$label = __( 'File password', 'vaultweave' );
			} elseif ( preg_match( '/^category:([1-9][0-9]*)$/D', $scope, $matches ) ) {
				/* translators: %s: category ID. */
				$label = sprintf( __( 'Password for category %s', 'vaultweave' ), $matches[1] );
			} elseif ( preg_match( '/^folder:([1-9][0-9]*)$/D', $scope, $matches ) ) {
				/* translators: %s: folder ID. */
				$label = sprintf( __( 'Password for folder %s', 'vaultweave' ), $matches[1] );
			} else {
				return '';
			}
			$field            = $instance . '_password_' . ( count( $fields ) + 1 );
			$fields[ $scope ] = '<div class="vwv-public-field"><label for="' . esc_attr( $field ) . '">' . esc_html( $label ) . '</label><input id="' . esc_attr( $field ) . '" type="password" name="vwv_passwords[' . esc_attr( $scope ) . ']" maxlength="4096" required autocomplete="off"></div>';
		}

		return '<section class="vwv-public-panel"><h3>' . esc_html__( 'Password-protected download', 'vaultweave' ) . '</h3><form class="vwv-public-form" method="post" action="' . esc_url( admin_url( 'admin-post.php', 'https' ) ) . '"><input type="hidden" name="action" value="vwv_file_password"><input type="hidden" name="vwv_file" value="' . esc_attr( $id ) . '"><input type="hidden" name="_wpnonce" value="' . esc_attr( wp_create_nonce( 'vwv_file_password_' . $id ) ) . '"><p class="vwv-public-help">' . esc_html__( 'Enter the access passwords provided by the file owner. Other access rules still apply.', 'vaultweave' ) . '</p>' . implode( '', $fields ) . '<button class="vwv-public-button" type="submit">' . esc_html__( 'Download file', 'vaultweave' ) . '</button></form></section>';
	}

	/**
	 * Builds a native labeled input with an instance-unique identifier.
	 *
	 * @since 1.0.0
	 * @param string $id Unique control ID.
	 * @param string $name Submitted field name.
	 * @param string $label Visible label.
	 * @param string $value Current value.
	 * @param string $type Native input type.
	 * @return string Escaped field.
	 */
	private static function vwv_field( $id, $name, $label, $value = '', $type = 'text' ) {
		if ( isset( self::$vwv_feedback[ $name ] ) && in_array( $name, array( 'vwv_title', 'vwv_recipient', 'vwv_days', 'vwv_uses', 'vwv_notes' ), true ) && is_string( self::$vwv_feedback[ $name ] ) && strlen( self::$vwv_feedback[ $name ] ) <= 160 && sanitize_text_field( self::$vwv_feedback[ $name ] ) === self::$vwv_feedback[ $name ] ) {
			$value = self::$vwv_feedback[ $name ];
		}
		return '<div class="vwv-public-field"><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label><input id="' . esc_attr( $id ) . '" type="' . esc_attr( $type ) . '" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '" maxlength="160"></div>';
	}

	/**
	 * Opens an operation/object-bound native POST form.
	 *
	 * @since 1.0.0
	 * @param string $operation Selected operation.
	 * @param int    $id Native file or zero for upload.
	 * @param bool   $upload Whether multipart bytes are required.
	 * @return string Safe form opening and hidden fields.
	 */
	private static function vwv_form( $operation, $id, $upload = false ) {
		return '<form class="vwv-public-form" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" data-vwv-submit="true"' . ( $upload ? ' enctype="multipart/form-data"' : '' ) . '><input type="hidden" name="action" value="vwv_frontend"><input type="hidden" name="vwv_operation" value="' . esc_attr( $operation ) . '"><input type="hidden" name="vwv_id" value="' . esc_attr( $id ) . '"><input type="hidden" name="vwv_return" value="' . esc_attr( self::vwv_return_url() ) . '"><input type="hidden" name="_vwv_nonce" value="' . esc_attr( wp_create_nonce( 'vwv_frontend_' . $operation . '_' . $id ) ) . '">';
	}

	/**
	 * Supplies truthful request-progress text, never fabricated upload percentages.
	 *
	 * @since 1.0.0
	 * @return string Safe live status region.
	 */
	private static function vwv_progress() {
		/* translators: 1: verified received bytes, 2: total file bytes. */
		$received = __( '%1$s of %2$s bytes verified by the server.', 'vaultweave' );
		return '<output class="vwv-public-progress" aria-live="polite" data-vwv-status="true" data-vwv-error="' . esc_attr__( 'Upload not completed. Keep this session and retry the same file; an uncertain publication needs review.', 'vaultweave' ) . '" data-vwv-different="' . esc_attr__( 'Choose the same file to resume the existing upload. Ask a manager to review an uncertain publication.', 'vaultweave' ) . '" data-vwv-received="' . esc_attr( $received ) . '" data-vwv-complete="' . esc_attr__( 'File stored privately and pending review.', 'vaultweave' ) . '" data-vwv-release="' . esc_attr__( 'The completed session receipt is retained. Submit the same file again to release that receipt without importing again.', 'vaultweave' ) . '" data-vwv-uploading="' . esc_attr__( 'Submitting. Keep this page open until the server responds.', 'vaultweave' ) . '" data-vwv-size-error="' . esc_attr__( 'The selected file exceeds the displayed upload limit.', 'vaultweave' ) . '"></output>';
	}

	/**
	 * Renders the actual protected-upload form only for authorized current users.
	 *
	 * @since 1.0.0
	 * @param string $instance Unique component ID.
	 * @return string Connected form or explicit unavailable state.
	 */
	private static function vwv_upload_form( $instance ) {
		if ( ! current_user_can( 'upload_vwv' ) && ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_notice( __( 'Your account cannot upload protected files.', 'vaultweave' ) );
		}
		if ( ! is_callable( array( 'VWV_Uploads', 'vwv_single' ) ) ) {
			return self::vwv_notice( __( 'Protected upload is unavailable until private review handling is configured. Existing files are unchanged.', 'vaultweave' ) );
		}
		$settings = VWV_Store::vwv_settings();
		/* translators: 1: configured file size in megabytes, 2: permitted extensions. */
		$help = sprintf( __( 'Maximum %1$d MB, in 2 MB parts (up to 32). File types: %2$s. Keep this browser session to resume. Files remain private pending review.', 'vaultweave' ), min( 64, $settings['max_upload_mb'] ), $settings['allowed_extensions'] );
		return self::vwv_form( 'upload', 0, true ) . '<p class="vwv-public-help">' . esc_html( $help ) . '</p>' . self::vwv_field( $instance . '_title', 'vwv_title', __( 'File title', 'vaultweave' ) ) . '<div class="vwv-public-field"><label for="' . esc_attr( $instance . '_file' ) . '">' . esc_html__( 'Choose file', 'vaultweave' ) . '</label><input type="file" required name="vwv_upload" id="' . esc_attr( $instance . '_file' ) . '"></div><button class="vwv-public-button" type="submit">' . esc_html__( 'Upload for review', 'vaultweave' ) . '</button>' . self::vwv_upload_gate() . self::vwv_progress() . '</form>';
	}

	/**
	 * Renders connected own-file editing, immutable replacement and recipient sharing.
	 *
	 * @since 1.0.0
	 * @param int    $id Actual owned native file.
	 * @param string $instance Unique form identifiers.
	 * @return string Connected management forms.
	 */
	private static function vwv_management( $id, $instance ) {
		$record = self::vwv_owned( $id );
		if ( is_wp_error( $record ) ) {
			return '';
		}
		if ( is_string( self::$vwv_feedback['vwv_description'] ?? null ) && strlen( self::$vwv_feedback['vwv_description'] ) <= 16000 ) {
			$record['description'] = wp_kses_post( self::$vwv_feedback['vwv_description'] );
		}
		$html = '<details class="vwv-public-panel"><summary>' . esc_html__( 'Manage file', 'vaultweave' ) . '</summary>' . self::vwv_form( 'edit', $id ) . self::vwv_field( $instance . '_title', 'vwv_title', __( 'File title', 'vaultweave' ), $record['title'] ) . '<div class="vwv-public-field"><label for="' . esc_attr( $instance . '_description' ) . '">' . esc_html__( 'Description', 'vaultweave' ) . '</label><textarea rows="4" maxlength="16000" name="vwv_description" id="' . esc_attr( $instance . '_description' ) . '">' . esc_textarea( $record['description'] ) . '</textarea></div><button class="vwv-public-button" type="submit">' . esc_html__( 'Save details', 'vaultweave' ) . '</button>' . self::vwv_progress() . '</form>';
		if ( 'protected' === ( $record['status'] ?? '' ) ) {
			if ( current_user_can( 'upload_vwv' ) || current_user_can( 'manage_vwv' ) ) {
				$replacement = VWV_Documents::vwv_can_replace_record( $record );
				if ( is_wp_error( $replacement ) ) {
					$html .= self::vwv_notice( $replacement->get_error_message() );
				} else {
					$html .= self::vwv_form( 'replace', $id, true ) . '<h4>' . esc_html__( 'Replace file', 'vaultweave' ) . '</h4><input type="hidden" name="vwv_expected" value="' . esc_attr( $record['current'] ) . '"><div class="vwv-public-field"><label for="' . esc_attr( $instance . '_replacement' ) . '">' . esc_html__( 'Replacement file', 'vaultweave' ) . '</label><input id="' . esc_attr( $instance . '_replacement' ) . '" type="file" name="vwv_upload" required></div>' . self::vwv_field( $instance . '_notes', 'vwv_notes', __( 'Release notes', 'vaultweave' ) ) . '<button class="vwv-public-button" type="submit">' . esc_html__( 'Replace file', 'vaultweave' ) . '</button>' . self::vwv_upload_gate() . self::vwv_progress() . '</form>';
				}
			}
			$html .= self::vwv_form( 'share', $id ) . '<h4>' . esc_html__( 'Create recipient link', 'vaultweave' ) . '</h4><p class="vwv-public-help">' . esc_html__( 'The recipient must have an account. Current access rules still apply.', 'vaultweave' ) . '</p>' . self::vwv_field( $instance . '_recipient', 'vwv_recipient', __( 'Recipient email', 'vaultweave' ), '', 'email' ) . self::vwv_field( $instance . '_days', 'vwv_days', __( 'Expires after days', 'vaultweave' ), '1', 'number' ) . self::vwv_field( $instance . '_uses', 'vwv_uses', __( 'Maximum uses (0 means no link limit)', 'vaultweave' ), '0', 'number' ) . '<button class="vwv-public-button" type="submit">' . esc_html__( 'Create recipient link', 'vaultweave' ) . '</button>' . self::vwv_progress() . '</form>';
		}
		return $html . '</details>';
	}

	/**
	 * Enforces exact actual ownership rather than a supplied user or browser flag.
	 *
	 * @since 1.0.0
	 * @param int $id Native file identifier.
	 * @return array|WP_Error Current internal owned record.
	 */
	private static function vwv_owned( $id ) {
		$actor  = get_current_user_id();
		$record = VWV_Store::vwv_record( $id );
		if ( ! $actor || is_wp_error( $record ) || $record['owner'] !== $actor || ( ! current_user_can( 'manage_own_vwv' ) && ! current_user_can( 'manage_vwv' ) ) || 'private' !== get_post_status( $id ) ) {
			return self::vwv_error( 'permission' );
		}
		return $record;
	}

	/**
	 * Executes selected native mutations after method, nonce, capability and ownership checks.
	 *
	 * @since 1.0.0
	 * @param string $operation upload, edit, replace or share.
	 * @param array  $input Untrusted submitted fields.
	 * @param array  $files Native upload structures, never arbitrary source paths.
	 * @return array|WP_Error Actual current native outcome or safe failure.
	 */
	public static function vwv_submit( $operation, array $input, array $files = array() ) {
		$id    = self::vwv_integer( $input['vwv_id'] ?? 0, 0, PHP_INT_MAX );
		$nonce = $input['_vwv_nonce'] ?? '';
		if ( ! self::vwv_is_post() || ! get_current_user_id() || ! in_array( $operation, array( 'upload', 'edit', 'replace', 'share' ), true ) || is_wp_error( $id ) || ! is_string( $nonce ) || ! wp_verify_nonce( $nonce, 'vwv_frontend_' . $operation . '_' . $id ) ) {
			return self::vwv_error( 'permission' );
		}
		$record = 'upload' === $operation && 0 === $id ? array() : self::vwv_owned( $id );
		if ( is_wp_error( $record ) || ( 'upload' === $operation && 0 !== $id ) ) {
			return self::vwv_error( 'permission' );
		}
		if ( 'upload' === $operation && isset( $input['vwv_phase'] ) ) {
			return self::vwv_upload_action( $input, $files );
		}
		if ( 'replace' === $operation && 'challenge' === ( $input['vwv_phase'] ?? null ) ) {
			return self::vwv_upload_challenge( 'replace', $input );
		}
		$title       = $input['vwv_title'] ?? '';
		$description = $input['vwv_description'] ?? '';
		if ( ! is_string( $title ) || strlen( $title ) > 160 || sanitize_text_field( $title ) !== $title || ! is_string( $description ) || strlen( $description ) > 16000 ) {
			return self::vwv_error( 'details' );
		}
		if ( 'edit' === $operation ) {
			if ( '' === trim( $title ) ) {
				return self::vwv_error( 'details' );
			}
			$result = wp_update_post(
				wp_slash(
					array(
						'ID'           => $id,
						'post_title'   => $title,
						'post_content' => wp_kses_post( $description ),
					)
				),
				true
			);
			return is_wp_error( $result ) ? $result : self::vwv_result( $id, $operation );
		}
		if ( 'share' === $operation ) {
			$email = $input['vwv_recipient'] ?? '';
			$days  = self::vwv_integer( $input['vwv_days'] ?? 1, 1, 365 );
			$uses  = self::vwv_integer( $input['vwv_uses'] ?? 0, 0, 1000000 );
			if ( ! is_string( $email ) || ! is_email( $email ) || strlen( $email ) > 254 || is_wp_error( $days ) || is_wp_error( $uses ) ) {
				return self::vwv_error( 'recipient' );
			}
			$user = get_user_by( 'email', $email );
			if ( ! $user || 'protected' !== ( $record['status'] ?? '' ) ) {
				return self::vwv_error( 'recipient' );
			}
			$result = VWV_Delivery::vwv_issue(
				$id,
				array(
					'mode'     => 'recipient',
					'user'     => (int) $user->ID,
					'starts'   => 0,
					'expires'  => time() + $days * DAY_IN_SECONDS,
					'max_uses' => $uses,
				)
			);
			return is_wp_error( $result ) ? $result : array(
				'operation' => 'share',
				'file'      => $id,
				'url'       => $result['url'] ?? '',
			);
		}
		if ( ! current_user_can( 'upload_vwv' ) && ! current_user_can( 'manage_vwv' ) ) {
			return self::vwv_error( 'permission' );
		}
		if ( 'upload' === $operation ) {
			if ( ! is_callable( array( 'VWV_Uploads', 'vwv_single' ) ) ) {
				return self::vwv_error( 'pending_unavailable' );
			}
			$result = self::vwv_upload_verified(
				'single',
				$input,
				$files,
				static function ( $handle ) use ( $files, $title, $description ) {
					return VWV_Uploads::vwv_single(
						$files['vwv_upload'] ?? array(),
						array(
							'title'       => $title,
							'description' => wp_kses_post( $description ),
						),
						$handle
					);
				}
			);
			return is_wp_error( $result ) ? $result : self::vwv_result( $result['file'], 'upload' );
		}
		$expected = $input['vwv_expected'] ?? '';
		$notes    = $input['vwv_notes'] ?? '';
		if ( 'replace' === $operation && ( ! is_string( $expected ) || ( $record['current'] ?? null ) !== $expected || ! is_string( $notes ) || strlen( $notes ) > 4000 || is_wp_error( VWV_Documents::vwv_can_replace( $id ) ) ) ) {
			return self::vwv_error( 'version_changed' );
		}
		return self::vwv_upload_verified(
			'replace',
			$input,
			$files,
			static function ( $handle ) use ( $files, $id, $expected, $notes, $operation ) {
				$upload = $files['vwv_upload'] ?? array();
				$hash   = isset( $upload['tmp_name'] ) && is_string( $upload['tmp_name'] ) && is_uploaded_file( $upload['tmp_name'] ) ? hash_file( 'sha256', $upload['tmp_name'] ) : false;
				if ( '' !== $handle ) {
					$state = VWV_Admission::vwv_read();
					if ( $state instanceof WP_Error || VWV_Gate_Runtime::vwv_upload_effect_state( $state, $handle ) instanceof WP_Error ) {
						return self::vwv_error( 'verification_required' );
					}
				}
				$source = self::vwv_stage( $upload );
				if ( $source instanceof WP_Error ) {
					return $source;
				}
				if ( ! is_string( $hash ) || ! hash_equals( $hash, hash_file( 'sha256', $source ) ) ) {
					return self::vwv_error( 'source_changed' );
				}
				if ( '' !== $handle ) {
					$state = VWV_Admission::vwv_read();
					if ( $state instanceof WP_Error || VWV_Gate_Runtime::vwv_upload_effect_state( $state, $handle ) instanceof WP_Error ) {
						return self::vwv_error( 'verification_required' );
					}
				}
				$result = VWV_Library::vwv_replace( $id, $source, $expected, $notes );
				return is_wp_error( $result ) ? $result : self::vwv_result( $id, $operation );
			}
		);
	}

	/**
	 * Connects fixed multipart phases to the native private upload lifecycle.
	 *
	 * @since 1.0.0
	 * @param array $input Nonce-checked current-subject fields.
	 * @param array $files Genuine native uploads, never supplied local paths.
	 * @return array|WP_Error Actual phase receipt.
	 */
	private static function vwv_upload_action( array $input, array $files ) {
		if ( ! is_callable( array( 'VWV_Uploads', 'vwv_start' ) ) ) {
			return self::vwv_error( 'pending_unavailable' );
		}
		$phase = $input['vwv_phase'];
		if ( 'challenge' === $phase || 'renew_challenge' === $phase ) {
			return self::vwv_upload_challenge( 'challenge' === $phase ? 'start' : 'renew', $input );
		}
		if ( 'reverify' === $phase ) {
			return self::vwv_upload_verified(
				'renew',
				$input,
				$files,
				static function ( $handle ) use ( $input ) {
					return VWV_Uploads::vwv_reverify( $input['vwv_session'] ?? '', $input['vwv_secret'] ?? '', $handle );
				}
			);
		}
		if ( 'start' === $phase ) {
			$size = self::vwv_integer( $input['vwv_size'] ?? 0, 1, 67108864 );
			if ( $size instanceof WP_Error ) {
				return $size;
			}
			return self::vwv_upload_verified(
				'start',
				$input,
				$files,
				static function ( $handle ) use ( $input, $size ) {
					return VWV_Uploads::vwv_start(
						array(
							'name'        => $input['vwv_name'] ?? '',
							'size'        => $size,
							'title'       => $input['vwv_title'] ?? '',
							'description' => $input['vwv_description'] ?? '',
						),
						$handle
					);
				}
			);
		}
		$id     = $input['vwv_session'] ?? '';
		$secret = $input['vwv_secret'] ?? '';
		if ( 'part' === $phase ) {
			$index = self::vwv_integer( $input['vwv_part'] ?? -1, 0, 31 );
			return is_wp_error( $index ) ? $index : VWV_Uploads::vwv_part( $id, $secret, $index, $files['vwv_upload'] ?? array() );
		}
		if ( 'status' === $phase ) {
			return VWV_Uploads::vwv_status( $id, $secret );
		}
		if ( 'finish' === $phase ) {
			return VWV_Uploads::vwv_finish( $id, $secret );
		}
		if ( 'forget' === $phase ) {
			return VWV_Uploads::vwv_forget( array( $id ) );
		}
		return self::vwv_error( 'phase' );
	}

	/**
	 * Verifies actual post-mutation state without trusting a callback success flag.
	 *
	 * @since 1.0.0
	 * @param int    $id Native file result.
	 * @param string $operation Completed operation.
	 * @return array|WP_Error Safe actual result.
	 */
	private static function vwv_result( $id, $operation ) {
		$record = self::vwv_owned( $id );
		if ( is_wp_error( $record ) || ( 'upload' === $operation && 'pending_review' !== ( $record['status'] ?? '' ) ) || ( 'replace' === $operation && 'protected' !== ( $record['status'] ?? '' ) ) ) {
			return self::vwv_error( 'unproved_result' );
		}
		return array(
			'operation' => $operation,
			'file'      => $id,
			'status'    => $record['status'],
			'title'     => sanitize_text_field( $record['title'] ),
		);
	}

	/**
	 * Stages only genuine native HTTP upload bytes inside an already denied directory.
	 *
	 * @since 1.0.0
	 * @param array $file Native PHP upload structure.
	 * @return string|WP_Error Contained request-owned source, never a browser-supplied path.
	 */
	private static function vwv_stage( array $file ) {
		$settings = VWV_Store::vwv_settings();
		if ( ! is_string( $file['tmp_name'] ?? null ) || ! is_uploaded_file( $file['tmp_name'] ) || UPLOAD_ERR_OK !== ( $file['error'] ?? null ) || ! is_string( $file['name'] ?? null ) || ! is_int( $file['size'] ?? null ) || ! is_int( $settings['max_upload_mb'] ) || ! is_string( $settings['allowed_extensions'] ) || $file['size'] < 1 || $file['size'] > min( 67108864, $settings['max_upload_mb'] * 1048576 ) || filesize( $file['tmp_name'] ) !== $file['size'] ) {
			return self::vwv_error( 'upload' );
		}
		$name      = sanitize_file_name( $file['name'] );
		$extension = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
		if ( '' === $name || ! in_array( $extension, array_map( 'trim', explode( ',', $settings['allowed_extensions'] ) ), true ) || in_array( $extension, array( 'php', 'phtml', 'phar', 'cgi', 'exe', 'bat', 'cmd', 'ps1' ), true ) ) {
			return self::vwv_error( 'upload_type' );
		}
		$type = wp_check_filetype_and_ext( $file['tmp_name'], $name );
		if ( empty( $type['ext'] ) || empty( $type['type'] ) || strtolower( $type['ext'] ) !== $extension ) {
			return self::vwv_error( 'upload_type' );
		}
		$prepared = VWV_Vault::vwv_prepare();
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		self::$vwv_staging = VWV_Vault::vwv_root() . '/incoming/frontend-' . bin2hex( random_bytes( 16 ) );
		if ( file_exists( self::$vwv_staging ) || ! wp_mkdir_p( self::$vwv_staging ) || ! self::vwv_private_directory( self::$vwv_staging ) ) {
			self::$vwv_staging = '';
			return self::vwv_error( 'staging' );
		}
		if ( ! function_exists( 'wp_handle_upload' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$file['name'] = $name;
		add_filter( 'upload_dir', array( __CLASS__, 'vwv_upload_directory' ), PHP_INT_MAX );
		try {
			$result = wp_handle_upload(
				$file,
				array(
					'test_form' => false,
					'mimes'     => array( $extension => $type['type'] ),
				)
			);
			$path   = $result['file'] ?? '';
			return is_string( $path ) && '' !== $path && empty( $result['error'] ) && VWV_Vault::vwv_contained( $path, self::$vwv_staging ) ? $path : self::vwv_error( 'staging' );
		} finally {
			remove_filter( 'upload_dir', array( __CLASS__, 'vwv_upload_directory' ), PHP_INT_MAX );
			self::$vwv_staging = '';
			wp_upload_dir( null, false, true );
		}
	}

	/**
	 * Overrides only this verified request's private native upload destination.
	 *
	 * @since 1.0.0
	 * @param array $directory Native upload directory data.
	 * @return array Denied staging or explicit failure, never public fallback.
	 */
	public static function vwv_upload_directory( array $directory ) {
		if ( '' === self::$vwv_staging || ! self::vwv_private_directory( self::$vwv_staging ) ) {
			$directory['error'] = __( 'Private upload staging is unavailable.', 'vaultweave' );
			return $directory;
		}
		$directory['path']    = self::$vwv_staging;
		$directory['basedir'] = self::$vwv_staging;
		$directory['subdir']  = '';
		$directory['url']     = content_url( '/vaultweave-private/incoming/' );
		$directory['baseurl'] = $directory['url'];
		return $directory;
	}

	/**
	 * Checks the exact server-created staging directory without treating it as a file.
	 *
	 * @since 1.0.0
	 * @param string $path Request-owned staging directory.
	 * @return bool Exact private directory containment.
	 */
	private static function vwv_private_directory( $path ) {
		$actual = realpath( $path );
		$root   = realpath( VWV_Vault::vwv_root() . '/incoming' );
		return false !== $actual && false !== $root && is_dir( $path ) && ! is_link( $path ) && strtolower( wp_normalize_path( $actual ) ) === strtolower( wp_normalize_path( $path ) ) && str_starts_with( strtolower( wp_normalize_path( $actual ) ), strtolower( trailingslashit( wp_normalize_path( $root ) ) ) );
	}

	/**
	 * Returns a same-origin local page URL stripped of submitted actions and secrets.
	 *
	 * @since 1.0.0
	 * @param string $candidate Optional submitted local return; defaults to current permalink.
	 * @return string Safe local destination.
	 */
	public static function vwv_return_url( $candidate = '' ) {
		$fallback = get_permalink();
		$fallback = $fallback ? $fallback : home_url( '/' );
		$url      = is_string( $candidate ) && '' !== $candidate ? $candidate : $fallback;
		$site     = wp_parse_url( home_url( '/' ) );
		$parts    = wp_parse_url( $url );
		if ( ! is_array( $parts ) || ( $parts['scheme'] ?? '' ) !== ( $site['scheme'] ?? '' ) || strtolower( $parts['host'] ?? '' ) !== strtolower( $site['host'] ?? '' ) || ( $parts['port'] ?? null ) !== ( $site['port'] ?? null ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || str_contains( $parts['path'] ?? '', '\\' ) || preg_match( '/[\x00-\x20]/', $url ) ) {
			return home_url( '/' );
		}
		$path    = $parts['path'] ?? '/';
		$decoded = rawurldecode( $path );
		if ( str_contains( $decoded, '..' ) || str_contains( $decoded, '\\' ) || preg_match( '/[\x00-\x20]/', $decoded ) ) {
			return home_url( '/' );
		}
		if ( preg_match( '#/(?:wp-admin|wp-login\.php)(?:/|$)#i', $path ) || str_contains( $path, '..' ) ) {
			return home_url( '/' );
		}
		$public_id = url_to_postid( $url );
		if ( home_url( '/' ) !== $url && ( ! $public_id || 'publish' !== get_post_status( $public_id ) ) ) {
			return home_url( '/' );
		}
		$query = array();
		parse_str( $parts['query'] ?? '', $query );
		$safe = array();
		if ( '' === $candidate ) {
			$display = filter_input_array( INPUT_GET, FILTER_UNSAFE_RAW );
			$query   = array_merge( $query, is_array( $display ) ? $display : array() );
		}
		foreach ( array( 'p', 'page_id' ) as $key ) {
			if ( isset( $query[ $key ] ) && ! is_wp_error( self::vwv_integer( $query[ $key ], 1, PHP_INT_MAX ) ) ) {
				$safe[ $key ] = $query[ $key ];
			}
		}
		foreach ( $query as $key => $values ) {
			if ( is_string( $key ) && preg_match( '/^vwv_public_[1-9][0-9]{0,3}$/D', $key ) && is_array( $values ) ) {
				$typed = self::vwv_query( $values );
				if ( ! is_wp_error( $typed ) ) {
					$safe[ $key ] = $typed;
				}
			} elseif ( is_string( $key ) && preg_match( '/^vwv_public_[1-9][0-9]{0,3}_file$/D', $key ) ) {
				$file = self::vwv_integer( $values, 1, PHP_INT_MAX );
				if ( ! is_wp_error( $file ) ) {
					$safe[ $key ] = $file;
				}
			}
		}

		return add_query_arg( $safe, ( $site['scheme'] ?? 'https' ) . '://' . $site['host'] . ( isset( $site['port'] ) ? ':' . $site['port'] : '' ) . $path );
	}

	/**
	 * Handles a dedicated POST and displays the genuine result without persisting secrets.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public static function vwv_handle() {
		$input     = filter_input_array( INPUT_POST, FILTER_UNSAFE_RAW );
		$input     = is_array( $input ) ? $input : array();
		$operation = $input['vwv_operation'] ?? '';
		$id        = self::vwv_integer( $input['vwv_id'] ?? 0, 0, PHP_INT_MAX );
		if ( ! self::vwv_is_post() || ! get_current_user_id() || ! is_string( $operation ) || is_wp_error( $id ) || ! is_string( $input['_vwv_nonce'] ?? null ) || ! wp_verify_nonce( $input['_vwv_nonce'], 'vwv_frontend_' . $operation . '_' . $id ) ) {
			wp_die( esc_html__( 'This file action is not authorized.', 'vaultweave' ), '', array( 'response' => 403 ) );
		}
		$files = array();
		if ( isset( $_FILES['vwv_upload'] ) && is_array( $_FILES['vwv_upload'] ) && isset( $_FILES['vwv_upload']['name'], $_FILES['vwv_upload']['tmp_name'], $_FILES['vwv_upload']['error'], $_FILES['vwv_upload']['size'] ) && is_string( $_FILES['vwv_upload']['name'] ) && is_string( $_FILES['vwv_upload']['tmp_name'] ) ) {
			$files['vwv_upload'] = array(
				'name'     => sanitize_file_name( wp_unslash( $_FILES['vwv_upload']['name'] ) ),
				'tmp_name' => sanitize_text_field( $_FILES['vwv_upload']['tmp_name'] ),
				'error'    => absint( $_FILES['vwv_upload']['error'] ),
				'size'     => absint( $_FILES['vwv_upload']['size'] ),
			);
		}
		$operation = $input['vwv_operation'] ?? '';
		$result    = self::vwv_submit( is_string( $operation ) ? $operation : '', $input, $files );
		nocache_headers();
		header( 'X-Robots-Tag: noindex, nofollow', true );
		if ( ( 'upload' === $operation && isset( $input['vwv_phase'] ) ) || ( 'replace' === $operation && 'challenge' === ( $input['vwv_phase'] ?? null ) ) ) {
			if ( is_wp_error( $result ) ) {
				wp_send_json_error(
					array(
						'code'    => $result->get_error_code(),
						'message' => $result->get_error_message(),
					),
					400
				);
			}
			wp_send_json_success( $result );
		}
		self::vwv_assets();
		$html = '<section class="vwv-public"><header class="vwv-public-header"><h2>' . esc_html__( 'Your file workspace', 'vaultweave' ) . '</h2></header><div class="vwv-public-body">';
		if ( is_wp_error( $result ) ) {
			self::$vwv_feedback = $input;
			$html              .= self::vwv_notice( $result->get_error_message() ) . '<p>' . esc_html__( 'Nothing is reported as complete until its private result is verified. Return to your file workspace to review the current state before retrying.', 'vaultweave' ) . '</p>';
			if ( 'upload' === $operation ) {
				$html .= self::vwv_upload_form( 'vwv_public_retry' );
			} elseif ( ! is_wp_error( self::vwv_owned( $id ) ) ) {
				$html .= self::vwv_management( $id, 'vwv_public_retry' );
			}
		} elseif ( 'share' === $result['operation'] ) {
			$html .= '<p>' . esc_html__( 'Recipient link created. Copy this link now; its secret is not displayed again here.', 'vaultweave' ) . '</p><p><a rel="nofollow" href="' . esc_url( $result['url'] ) . '">' . esc_html( $result['url'] ) . '</a></p>';
		} else {
			$html .= '<p>' . esc_html( 'upload' === $result['operation'] ? __( 'Your file was stored privately and is pending review.', 'vaultweave' ) : __( 'Your file was updated.', 'vaultweave' ) ) . '</p>';
		}
		$html .= '<a class="vwv-public-button" href="' . esc_url( self::vwv_return_url( $input['vwv_return'] ?? '' ) ) . '">' . esc_html__( 'Return to files', 'vaultweave' ) . '</a></div></section>';
		status_header( is_wp_error( $result ) ? 400 : 200 );
		echo '<!doctype html><html lang="' . esc_attr( get_bloginfo( 'language' ) ) . '"><head><meta charset="' . esc_attr( get_bloginfo( 'charset' ) ) . '"><meta name="viewport" content="width=device-width, initial-scale=1"><title>' . esc_html__( 'VaultWeave file workspace', 'vaultweave' ) . '</title>';
		wp_head();
		echo '</head><body><main>' . wp_kses( $html, self::vwv_allowed_html() ) . '</main>';
		wp_footer();
		echo '</body></html>';
		exit;
	}

	/**
	 * Reads the actual native request method, including PHP's isolated HTTP server.
	 *
	 * @since 1.0.0
	 * @return bool Whether this is a native POST request.
	 */
	private static function vwv_is_post() {
		return isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) && 'POST' === sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) );
	}

	/**
	 * Converts canonical integer input without truncating or coercing invalid values.
	 *
	 * @since 1.0.0
	 * @param mixed $value Submitted integer or canonical decimal string.
	 * @param int   $minimum Inclusive lower bound.
	 * @param int   $maximum Inclusive upper bound.
	 * @return int|WP_Error Typed integer or invalid input.
	 */
	private static function vwv_integer( $value, $minimum, $maximum ) {
		if ( is_string( $value ) && preg_match( '/^(?:0|[1-9][0-9]{0,18})$/D', $value ) && (string) (int) $value === $value ) {
			$value = (int) $value;
		}
		return is_int( $value ) && $value >= $minimum && $value <= $maximum ? $value : self::vwv_error( 'integer' );
	}

	/**
	 * Presents only established customer states without exposing internal manifests.
	 *
	 * @since 1.0.0
	 * @param string $status Native status.
	 * @return string Translated label.
	 */
	private static function vwv_status_label( $status ) {
		return 'protected' === $status ? __( 'Protected', 'vaultweave' ) : ( in_array( $status, array( 'pending', 'pending_review' ), true ) ? __( 'Pending review', 'vaultweave' ) : __( 'Unavailable', 'vaultweave' ) );
	}

	/**
	 * Renders a safe explicit inline failure.
	 *
	 * @since 1.0.0
	 * @param string $message Plain customer-facing explanation.
	 * @return string Safe notice markup.
	 */
	private static function vwv_notice( $message ) {
		return '<p class="vwv-public-notice" role="status">' . esc_html( $message ) . '</p>';
	}

	/**
	 * Returns a safe stable failure without raw paths, credentials or foreign identities.
	 *
	 * @since 1.0.0
	 * @param string $code Stable suffix.
	 * @return WP_Error Safe failure.
	 */
	private static function vwv_error( $code ) {
		return new WP_Error( 'vwv_frontend_' . $code, __( 'The file action could not be completed. Check your permissions, the file limits and its current state before retrying.', 'vaultweave' ) );
	}
	/**
	 * Resolves real upload selection without changing settings or issuing evidence.
	 *
	 * @since 1.0.0
	 * @return string|WP_Error Current selection or explicit unavailable configuration.
	 */
	private static function vwv_upload_selection(): string|WP_Error {
		$state = VWV_Admission::vwv_read();
		if ( $state instanceof WP_Error ) {
			return $state;
		}
		if ( ! class_exists( 'VWV_Gate_Configuration' ) ) {
			return array_key_exists( 'gate_configuration', $state ) ? self::vwv_error( 'verification_unavailable' ) : 'none';
		}
		$prepared = VWV_Gate_Configuration::vwv_prepare( $state );
		if ( $prepared instanceof WP_Error ) {
			return $prepared;
		}
		try {
			$current = VWV_Gate_Configuration::vwv_candidate( $state, $prepared['handle'] );
			return $current instanceof WP_Error ? $current : $current['selection']['surfaces']['upload'];
		} finally {
			VWV_Gate_Configuration::vwv_forget( $prepared['handle'] );
		}
	}

	/**
	 * Renders an inert selected-upload placeholder; GET creates no challenge or session.
	 *
	 * @since 1.0.0
	 * @return string Escaped scoped controls or genuine setup warning.
	 */
	public static function vwv_upload_gate(): string {
		$selected = self::vwv_upload_selection();
		if ( 'none' === $selected ) {
			return '';
		}
		if ( $selected instanceof WP_Error || ! is_callable( array( 'VWV_Gate_Runtime', 'vwv_prepare_upload' ) ) ) {
			return self::vwv_notice( __( 'Upload verification is unavailable. Contact the site administrator; no upload has been approved.', 'vaultweave' ) );
		}
		wp_enqueue_script( 'vwv-gate-runtime' );
		return '<div data-vwv-upload-gate><p role="status" aria-live="polite">' . esc_html__( 'Submit to verify this file. If a transfer pauses, submit again to verify and resume the same upload.', 'vaultweave' ) . '</p><noscript>' . esc_html__( 'JavaScript and the configured verification service are required for this upload.', 'vaultweave' ) . '</noscript></div>';
	}

	/**
	 * Issues only a genuine current native POST-bound upload challenge.
	 *
	 * @since 1.0.0
	 * @param string $operation Actual start, replace or renew operation.
	 * @param array  $input Existing authenticated controller fields.
	 * @return array|WP_Error Public widget markup, never an upload secret or proof.
	 */
	private static function vwv_upload_challenge( string $operation, array $input ): array|WP_Error {
		$selected = self::vwv_upload_selection();
		if ( $selected instanceof WP_Error ) {
			return $selected;
		}
		if ( 'none' === $selected ) {
			return array(
				'required' => false,
				'html'     => '',
			);
		}
		if ( ! is_callable( array( 'VWV_Uploads', 'vwv_bot_begin_scope' ) ) || ! is_callable( array( 'VWV_Gate_Runtime', 'vwv_widget' ) ) ) {
			return self::vwv_error( 'verification_unavailable' );
		}
		$scope = VWV_Uploads::vwv_bot_begin_scope(
			$operation,
			array(
				'input'  => $input,
				'upload' => array(),
			)
		);
		if ( $scope instanceof WP_Error ) {
			return $scope;
		}
		try {
			$html = VWV_Gate_Runtime::vwv_widget( 'upload', $scope );
			return $html instanceof WP_Error ? $html : array(
				'required' => '' !== $html,
				'html'     => $html,
			);
		} finally {
			VWV_Uploads::vwv_bot_forget( $scope );
		}
	}

	/**
	 * Prepares real provider facts outside the native effect's original transaction.
	 *
	 * @since 1.0.0
	 * @param string   $phase Actual selected native phase.
	 * @param array    $input Authenticated typed native fields.
	 * @param array    $files Actual PHP upload structures.
	 * @param callable $consume Outside-only native operation receiving a private handle.
	 * @return mixed Actual native outcome or denied verification.
	 */
	private static function vwv_upload_verified( string $phase, array $input, array $files, callable $consume ): mixed {
		$selected = self::vwv_upload_selection();
		if ( $selected instanceof WP_Error ) {
			return $selected;
		}
		if ( 'none' === $selected ) {
			return $consume( '' );
		}
		if ( ! is_callable( array( 'VWV_Gate_Runtime', 'vwv_prepare_upload' ) ) ) {
			return self::vwv_error( 'verification_unavailable' );
		}
		$scope = VWV_Uploads::vwv_bot_scope(
			$phase,
			array(
				'input'  => $input,
				'upload' => $files['vwv_upload'] ?? array(),
			)
		);
		if ( $scope instanceof WP_Error ) {
			return $scope;
		}
		$handle = '';
		try {
			$prepared = VWV_Gate_Runtime::vwv_prepare_upload(
				$scope,
				array(
					'challenge'    => $input['vwv_gate_challenge'] ?? '',
					'token'        => $input['vwv_gate_token'] ?? '',
					'continuation' => '',
				)
			);
			if ( $prepared instanceof WP_Error ) {
				return $prepared;
			}
			$handle = $prepared['handle'];
			if ( 'replace' === $phase ) {
				$changed = VWV_Admission::vwv_change(
					static function ( $state ) use ( $scope, $handle ) {
						$result = VWV_Gate_Runtime::vwv_upload_consume_state( $state, $handle, $scope );
						return $result instanceof WP_Error ? $result : $result['state'];
					}
				);
				if ( $changed instanceof WP_Error ) {
					return $changed;
				}
			}
			return $consume( $handle );
		} finally {
			if ( '' !== $handle ) {
				VWV_Gate_Runtime::vwv_forget( $handle );
			}
			VWV_Uploads::vwv_bot_forget( $scope );
		}
	}
}
