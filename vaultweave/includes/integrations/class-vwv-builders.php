<?php
/**
 * Native editor adapters for the current-user frontend renderer.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/** Supplies presentation controls without creating an authorization channel. */
final class VWV_Builders {

	/**
	 * Attach native registration hooks once.
	 *
	 * @return void
	 */
	public static function vwv_register() {
		if ( ! has_action( 'init', array( __CLASS__, 'vwv_blocks' ) ) ) {
			add_action( 'init', array( __CLASS__, 'vwv_blocks' ) );
			add_action( 'elementor/widgets/register', array( __CLASS__, 'vwv_widgets' ) );
			add_action( 'template_redirect', array( __CLASS__, 'vwv_private_headers' ) );
		}
	}

	/**
	 * Prevent shared HTTP caching before a native widget page emits its header.
	 *
	 * @return void
	 */
	public static function vwv_private_headers() {
		if ( ! is_singular() || headers_sent() ) {
			return;
		}
		$data = get_post_meta( get_queried_object_id(), '_elementor_data', true );
		if ( is_string( $data ) && 1 === preg_match( '/"widgetType"\s*:\s*"vwv-(?:library|portal|file|upload|my-files)"/', $data ) ) {
			nocache_headers();
		}
	}

	/**
	 * Return the fixed shared view labels.
	 *
	 * @return array<string,string> View labels.
	 */
	public static function vwv_views() {
		return array(
			'library'  => __( 'Library', 'vaultweave' ),
			'portal'   => __( 'Client portal', 'vaultweave' ),
			'file'     => __( 'File', 'vaultweave' ),
			'upload'   => __( 'Upload', 'vaultweave' ),
			'my_files' => __( 'My files', 'vaultweave' ),
		);
	}

	/**
	 * Allow only bounded display fields. Unknown fields are discarded.
	 *
	 * @param array $attributes Untrusted editor attributes.
	 * @return array Normalized presentation attributes, without identity or proof.
	 */
	public static function vwv_attributes( array $attributes ) {
		$id           = isset( $attributes['id'] ) ? $attributes['id'] : 0;
		$per_page     = isset( $attributes['per_page'] ) ? $attributes['per_page'] : 20;
		$title        = isset( $attributes['title'] ) && is_string( $attributes['title'] ) ? sanitize_text_field( $attributes['title'] ) : '';
		$presentation = isset( $attributes['presentation'] ) && is_string( $attributes['presentation'] ) ? $attributes['presentation'] : 'list';
		return array(
			'id'           => ( is_int( $id ) || ( is_string( $id ) && ctype_digit( $id ) && 15 >= strlen( $id ) ) ) && 0 <= $id && 999999999999999 >= $id ? (int) $id : 0,
			'title'        => mb_substr( $title, 0, 160 ),
			'per_page'     => ( is_int( $per_page ) || ( is_string( $per_page ) && ctype_digit( $per_page ) && 3 >= strlen( $per_page ) ) ) ? max( 1, min( 100, (int) $per_page ) ) : 20,
			'presentation' => in_array( $presentation, array( 'list', 'grid', 'tree', 'table' ), true ) ? $presentation : 'list',
		);
	}

	/**
	 * Render through the single access-aware component, never a saved preview.
	 *
	 * @param string $view Fixed shared view.
	 * @param array  $attributes Presentation attributes only.
	 * @return string Current-request HTML or an unavailable message.
	 */
	public static function vwv_render( $view, array $attributes = array() ) {
		$views = self::vwv_views();
		if ( ! is_string( $view ) || ! isset( $views[ $view ] ) || ! is_callable( array( 'VWV_Frontend', 'vwv_render' ) ) ) {
			return '<p class="vwv-public">' . esc_html__( 'This VaultWeave view is unavailable.', 'vaultweave' ) . '</p>';
		}
		$html = VWV_Frontend::vwv_render( $view, self::vwv_attributes( $attributes ) );
		return is_string( $html ) ? $html : '<p class="vwv-public">' . esc_html__( 'This VaultWeave view is unavailable.', 'vaultweave' ) . '</p>';
	}

	/**
	 * Register native dynamic blocks and their editor-only dependency.
	 *
	 * @return void
	 */
	public static function vwv_blocks() {
		wp_register_script( 'vwv-builders', VWV_URL . 'assets/js/builders.js', array( 'wp-blocks', 'wp-element', 'wp-components', 'wp-block-editor', 'wp-i18n', 'wp-server-side-render' ), VWV_VERSION, true );
		wp_set_script_translations( 'vwv-builders', 'vaultweave', VWV_PATH . 'languages' );
		foreach ( self::vwv_views() as $view => $label ) {
			register_block_type(
				'vaultweave/' . str_replace( '_', '-', $view ),
				array(
					'api_version'     => 3,
					'title'           => 'VaultWeave: ' . $label,
					'category'        => 'widgets',
					'editor_script'   => 'vwv-builders',
					'editor_style'    => 'vwv-frontend',
					'attributes'      => array(
						'id'           => array(
							'type'    => 'integer',
							'default' => 0,
						),
						'title'        => array(
							'type'    => 'string',
							'default' => '',
						),
						'per_page'     => array(
							'type'    => 'integer',
							'default' => 20,
						),
						'presentation' => array(
							'type'    => 'string',
							'enum'    => array( 'list', 'grid', 'tree', 'table' ),
							'default' => 'list',
						),
					),
					'supports'        => array(
						'html'            => false,
						'customClassName' => false,
					),
					'render_callback' => static function ( $attributes ) use ( $view ) {
						return self::vwv_render( $view, is_array( $attributes ) ? $attributes : array() );
					},
				)
			);
		}
	}

	/**
	 * Describe real availability without claiming an installed provider.
	 *
	 * @return array Enablement, provider and shared renderer availability.
	 */
	public static function vwv_status() {
		return array(
			'enabled'  => true === apply_filters( 'vwv_elementor_enabled', false ),
			'provider' => class_exists( '\Elementor\Widget_Base' ) && method_exists( '\Elementor\Widget_Base', 'is_dynamic_content' ),
			'renderer' => is_callable( array( 'VWV_Frontend', 'vwv_render' ) ) && is_callable( array( 'VWV_Frontend', 'vwv_allowed_html' ) ),
		);
	}

	/**
	 * Register current native widgets only when explicitly enabled.
	 *
	 * @param object $manager Native Elementor widgets manager.
	 * @return void
	 */
	public static function vwv_widgets( $manager ) {
		$status = self::vwv_status();
		if ( ! $status['enabled'] || ! $status['provider'] || ! is_object( $manager ) || ! is_callable( array( $manager, 'register' ) ) ) {
			return;
		}
		foreach ( array_keys( self::vwv_views() ) as $view ) {
			$manager->register( self::vwv_widget( $view ) );
		}
	}

	/**
	 * Create a native widget whose trusted default arguments survive reconstruction.
	 *
	 * @param string $view Fixed registered view.
	 * @return \Elementor\Widget_Base Native dynamic widget.
	 */
	private static function vwv_widget( $view ) {
		return new class( array(), array( 'vwv_view' => $view ) ) extends \Elementor\Widget_Base {

			/**
			 * Fixed view selected by the registered widget type.
			 *
			 * @var string
			 */
			private $vwv_view = 'library';

			/**
			 * Preserve native instance construction and trusted type arguments.
			 *
			 * @param array      $data Native element data.
			 * @param array|null $args Native registered type arguments.
			 */
			public function __construct( $data = array(), $args = null ) {
				$views          = VWV_Builders::vwv_views();
				$this->vwv_view = is_array( $args ) && isset( $args['vwv_view'] ) && is_string( $args['vwv_view'] ) && isset( $views[ $args['vwv_view'] ] ) ? $args['vwv_view'] : 'library';
				parent::__construct( $data, $args );
			}

			/**
			 * Return the native type name.
			 *
			 * @return string Widget identifier.
			 */
			public function get_name() {
				return 'vwv-' . str_replace( '_', '-', $this->vwv_view );
			}

			/**
			 * Return the customer-facing widget title.
			 *
			 * @return string Translated label.
			 */
			public function get_title() {
				$views = VWV_Builders::vwv_views();
				return 'VaultWeave: ' . $views[ $this->vwv_view ];
			}

			/**
			 * Use a native provider icon.
			 *
			 * @return string Icon class.
			 */
			public function get_icon() {
				return 'eicon-folder';
			}

			/**
			 * Prevent cross-user element-output caching.
			 *
			 * @return bool Always dynamic.
			 */
			protected function is_dynamic_content(): bool {
				return true;
			}

			/**
			 * Load the shared component styles through the native widget lifecycle.
			 *
			 * @return string[] Registered local stylesheet handles.
			 */
			public function get_style_depends() {
				return array( 'vwv-frontend' );
			}

			/**
			 * Load connected form behavior in native previews and rendered widgets.
			 *
			 * @return string[] Registered local script handles.
			 */
			public function get_script_depends() {
				return array( 'vwv-frontend' );
			}

			/**
			 * Keep private output dynamic even when a widget forces native caching.
			 *
			 * @return bool Whether native cache construction needs a placeholder.
			 */
			protected function should_render_shortcode() {
				return false !== has_filter( 'elementor/element/should_render_shortcode', '__return_true' );
			}

			/**
			 * Never save authorized rendered contents into post content.
			 *
			 * @return void
			 */
			public function render_plain_content() {}

			/**
			 * Add native bounded presentation controls.
			 *
			 * @return void
			 */
			protected function register_controls() {
				$this->start_controls_section( 'vwv_display', array( 'label' => __( 'Display', 'vaultweave' ) ) );
				$this->add_control(
					'title',
					array(
						'label'   => __( 'Title', 'vaultweave' ),
						'type'    => \Elementor\Controls_Manager::TEXT,
						'default' => '',
					)
				);
				if ( 'file' === $this->vwv_view ) {
					$this->add_control(
						'id',
						array(
							'label'   => __( 'File ID', 'vaultweave' ),
							'type'    => \Elementor\Controls_Manager::NUMBER,
							'min'     => 1,
							'step'    => 1,
							'default' => 0,
						)
					);
				}
				if ( in_array( $this->vwv_view, array( 'library', 'portal', 'my_files' ), true ) ) {
					$this->add_control(
						'per_page',
						array(
							'label'   => __( 'Files per page', 'vaultweave' ),
							'type'    => \Elementor\Controls_Manager::NUMBER,
							'min'     => 1,
							'max'     => 100,
							'step'    => 1,
							'default' => 20,
						)
					);
					$this->add_control(
						'presentation',
						array(
							'label'   => __( 'Presentation', 'vaultweave' ),
							'type'    => \Elementor\Controls_Manager::SELECT,
							'default' => 'list',
							'options' => array(
								'list'  => __( 'List', 'vaultweave' ),
								'grid'  => __( 'Grid', 'vaultweave' ),
								'tree'  => __( 'Tree', 'vaultweave' ),
								'table' => __( 'Table', 'vaultweave' ),
							),
						)
					);
				}
				$this->end_controls_section();
			}

			/**
			 * Render current-user HTML and preserve only the renderer's safe markup.
			 *
			 * @return void
			 */
			protected function render() {
				if ( true !== apply_filters( 'vwv_elementor_enabled', false ) || ! is_callable( array( 'VWV_Frontend', 'vwv_allowed_html' ) ) ) {
					echo '<p class="vwv-public">' . esc_html__( 'This VaultWeave view is unavailable.', 'vaultweave' ) . '</p>';
					return;
				}
				$settings = $this->get_settings_for_display();
				echo wp_kses( VWV_Builders::vwv_render( $this->vwv_view, is_array( $settings ) ? $settings : array() ), VWV_Frontend::vwv_allowed_html() );
			}
		};
	}
}
