<?php
/**
 * Safe editable customer templates and one shared preview renderer.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Expands allowlisted text tokens without executing customer markup.
 *
 * @since 1.0.0
 */
final class VWV_Templates {

	/**
	 * Returns a nondisclosing template error.
	 *
	 * @since 1.0.0
	 * @param string $code Optional. Machine-readable reason. Default invalid.
	 * @return WP_Error Safe customer failure.
	 */
	private static function vwv_error( $code = 'invalid' ) {
		return new WP_Error( 'vwv_template_' . $code, __( 'The template is unavailable or contains unsupported content.', 'vaultweave' ) );
	}

	/**
	 * Defines immutable original defaults for every selected surface.
	 *
	 * @since 1.0.0
	 * @return array Default definitions keyed by immutable reference.
	 */
	public static function vwv_defaults() {
		$contents = array(
			'package' => '<h2>{{file.title}}</h2><p>{{file.description}}</p><p class="vwv-template-note">{{file.version}}</p><p>{{download.button}}</p>',
			'page'    => '<h2>{{file.title}}</h2><p>{{file.description}}</p><p>{{message}}</p><p>{{download.button}}</p>',
			'link'    => '<p><strong>{{file.title}}</strong></p><p>{{download.button}}</p>',
			'email'   => '<h2>{{file.title}}</h2><p>{{recipient.name}}</p><p>{{message}}</p><p>{{download.button}}</p><p class="vwv-template-note">{{file.owner}}</p>',
		);
		$result   = array();
		foreach ( $contents as $kind => $content ) {
			$result[ 'builtin:' . $kind ] = array(
				'schema'         => 1,
				'kind'           => $kind,
				'content'        => $content,
				'accent'         => '#1047DC',
				'button_color'   => '#1047DC',
				'button_label'   => __( 'Download file', 'vaultweave' ),
				'theme_override' => false,
				'revision'       => 1,
			);
		}
		return $result;
	}

	/**
	 * Exposes supported token meanings for a real selected surface.
	 *
	 * @since 1.0.0
	 * @param string $kind Package, page, link or email.
	 * @return array|WP_Error Token descriptions or unknown surface.
	 */
	public static function vwv_tokens( $kind ) {
		if ( ! is_string( $kind ) || ! isset( self::vwv_defaults()[ 'builtin:' . $kind ] ) ) {
			return self::vwv_error();
		}
		return array(
			'file.title'       => __( 'Current permitted file title.', 'vaultweave' ),
			'file.description' => __( 'Current permitted description as plain text.', 'vaultweave' ),
			'file.version'     => __( 'Current permitted version identifier.', 'vaultweave' ),
			'file.owner'       => __( 'Current permitted owner display name.', 'vaultweave' ),
			'recipient.name'   => __( 'Server-resolved intended recipient name.', 'vaultweave' ),
			'message'          => __( 'Plain message supplied by the current workflow.', 'vaultweave' ),
			'download.button'  => __( 'Authorized controlled download button, or unavailable text.', 'vaultweave' ),
		);
	}

	/**
	 * Parses a contained UTF-8 fragment without external resources.
	 *
	 * @since 1.0.0
	 * @param string $content Bounded UTF-8 template fragment.
	 * @return array|WP_Error DOM document and its sole fragment root.
	 */
	private static function vwv_document( $content ) {
		if ( ! is_string( $content ) || strlen( $content ) > 65536 || '' === trim( $content ) || wp_check_invalid_utf8( $content, true ) !== $content || preg_match( '/<\?|<%|<!/i', $content ) ) {
			return self::vwv_error( 'markup' );
		}
		$document = new DOMDocument( '1.0', 'UTF-8' );
		$loaded   = $document->loadHTML( '<!doctype html><html><head><meta charset="UTF-8"></head><body><div id="vwv-template-root">' . $content . '</div></body></html>', LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING );
		if ( ! $loaded ) {
			return self::vwv_error( 'markup' );
		}
		$root = $document->getElementById( 'vwv-template-root' );
		$body = $document->getElementsByTagName( 'body' )->item( 0 );
		if ( ! $root || ! $body || 1 !== count( $body->childNodes ) || ! $body->firstChild->isSameNode( $root ) ) {
			return self::vwv_error( 'markup' );
		}
		return array( $document, $root );
	}

	/**
	 * Validates every fragment node and rejects executable or unknown constructs.
	 *
	 * @since 1.0.0
	 * @param DOMNode $node Fragment node.
	 * @param array   $tokens Allowed token names.
	 * @param int     $depth Optional. Current nesting depth. Default 0.
	 * @return bool True only for allowlisted markup and complete known tokens.
	 */
	private static function vwv_node( DOMNode $node, array $tokens, $depth = 0 ) {
		if ( $depth > 24 ) {
			return false;
		}
		if ( XML_TEXT_NODE === $node->nodeType ) {
			preg_match_all( '/\{\{([^{}]*)\}\}/', $node->nodeValue, $matches );
			foreach ( $matches[1] as $token ) {
				if ( ! array_key_exists( $token, $tokens ) ) {
					return false;
				}
			}
			$plain = str_replace( $matches[0], '', $node->nodeValue );
			return false === strpos( $plain, '{{' ) && false === strpos( $plain, '}}' );
		}
		if ( XML_ELEMENT_NODE !== $node->nodeType || ! in_array( $node->nodeName, array( 'div', 'section', 'span', 'p', 'h2', 'h3', 'h4', 'strong', 'em', 'ul', 'ol', 'li', 'br', 'blockquote', 'hr' ), true ) ) {
			return false;
		}
		foreach ( $node->attributes as $attribute ) {
			if ( 'class' !== $attribute->name || ! preg_match( '/^vwv-template-(?:lead|note|list)(?: vwv-template-(?:lead|note|list))*$/D', $attribute->value ) ) {
				return false;
			}
		}
		foreach ( $node->childNodes as $child ) {
			if ( ! self::vwv_node( $child, $tokens, $depth + 1 ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Serializes only fragment children, excluding internal document wrappers.
	 *
	 * @since 1.0.0
	 * @param DOMDocument $document Parsed document.
	 * @param DOMNode     $root Internal root.
	 * @return string Safe fragment HTML.
	 */
	private static function vwv_html( DOMDocument $document, DOMNode $root ) {
		$html = '';
		foreach ( $root->childNodes as $child ) {
			$html .= $document->saveHTML( $child );
		}
		return $html;
	}

	/**
	 * Validates and canonicalizes a complete saved definition.
	 *
	 * @since 1.0.0
	 * @param array $definition Exact schema1 definition.
	 * @return array|WP_Error Safe definition retaining supported original content.
	 */
	public static function vwv_validate( array $definition ) {
		$keys = array( 'schema', 'kind', 'content', 'accent', 'button_color', 'button_label', 'theme_override', 'revision' );
		if ( count( $definition ) !== count( $keys ) || array_diff( $keys, array_keys( $definition ) ) || 1 !== $definition['schema'] || ! is_string( $definition['kind'] ) || ! is_bool( $definition['theme_override'] ) || ! is_int( $definition['revision'] ) || $definition['revision'] < 1 ) {
			return self::vwv_error();
		}
		$tokens = self::vwv_tokens( $definition['kind'] );
		if ( is_wp_error( $tokens ) ) {
			return $tokens;
		}
		foreach ( array( 'accent', 'button_color' ) as $key ) {
			if ( '' === $definition[ $key ] ) {
				$definition[ $key ] = '#1047DC';
			}
			if ( ! is_string( $definition[ $key ] ) || ! preg_match( '/^#[a-fA-F0-9]{6}$/D', $definition[ $key ] ) ) {
				return self::vwv_error( 'color' );
			}
		}
		if ( ! is_string( $definition['button_label'] ) || '' === trim( $definition['button_label'] ) || strlen( $definition['button_label'] ) > 160 || sanitize_text_field( $definition['button_label'] ) !== $definition['button_label'] ) {
			return self::vwv_error( 'label' );
		}
		$parsed = self::vwv_document( $definition['content'] );
		if ( is_wp_error( $parsed ) ) {
			return $parsed;
		}
		list( $document, $root ) = $parsed;
		if ( count( $document->getElementsByTagName( '*' ) ) > 260 ) {
			return self::vwv_error( 'markup' );
		}
		foreach ( $root->childNodes as $node ) {
			if ( ! self::vwv_node( $node, $tokens ) ) {
				return self::vwv_error( 'markup' );
			}
		}
		$definition['content']      = self::vwv_html( $document, $root );
		$definition['accent']       = strtoupper( $definition['accent'] );
		$definition['button_color'] = strtoupper( $definition['button_color'] );
		return $definition;
	}

	/**
	 * Authorizes a saved template management operation.
	 *
	 * @since 1.0.0
	 * @param int $id Exact template post ID.
	 * @return bool Current manager or authorized exact owner.
	 */
	private static function vwv_manage( $id ) {
		return is_int( $id ) && $id > 0 && 'vwv_template' === get_post_type( $id ) && ( current_user_can( 'manage_vwv' ) || ( current_user_can( 'manage_own_vwv' ) && (int) get_post_field( 'post_author', $id ) === get_current_user_id() ) );
	}

	/**
	 * Returns a private owned definition without foreign enumeration.
	 *
	 * @since 1.0.0
	 * @param int $id Saved template post ID.
	 * @return array|WP_Error Valid definition plus safe ID/title/owner fields.
	 */
	public static function vwv_get( $id ) {
		if ( ! self::vwv_manage( $id ) ) {
			return self::vwv_error( 'forbidden' );
		}
		$rows = get_post_meta( $id, '_vwv_template', false );
		if ( 1 !== count( $rows ) || ! is_array( $rows[0] ) ) {
			return self::vwv_error( 'state' );
		}
		$definition = self::vwv_validate( $rows[0] );
		return is_wp_error( $definition ) ? $definition : array(
			'id'         => $id,
			'title'      => sanitize_text_field( get_the_title( $id ) ),
			'owner'      => (int) get_post_field( 'post_author', $id ),
			'definition' => $definition,
		);
	}

	/**
	 * Lists one bounded page of templates the current customer can manage.
	 *
	 * @since 1.0.0
	 * @param string $kind Selected surface.
	 * @param int    $page Optional. Positive page up to 10000. Default 1.
	 * @return array|WP_Error Safe items and actual page count.
	 */
	public static function vwv_list( $kind, $page = 1 ) {
		if ( is_wp_error( self::vwv_tokens( $kind ) ) || ! is_int( $page ) || $page < 1 || $page > 10000 || ( ! current_user_can( 'manage_vwv' ) && ! current_user_can( 'manage_own_vwv' ) ) ) {
			return self::vwv_error( 'forbidden' );
		}
		$args = array(
			'post_type'      => 'vwv_template',
			'post_status'    => 'private',
			'fields'         => 'ids',
			'posts_per_page' => 20,
			'no_found_rows'  => true,
			'orderby'        => 'ID',
			'order'          => 'DESC',
		);
		if ( ! current_user_can( 'manage_vwv' ) ) {
			$args['author'] = get_current_user_id();
		}
		$items = array();
		for ( $batch = 1; $batch <= 26; ++$batch ) {
			$args['paged'] = $batch;
			$query         = new WP_Query( $args );
			if ( 26 === $batch && $query->posts ) {
				return self::vwv_error( 'limit' );
			}
			foreach ( $query->posts as $id ) {
				$item = self::vwv_get( $id );
				if ( is_wp_error( $item ) ) {
					return $item;
				}
				if ( $kind === $item['definition']['kind'] ) {
					$items[] = $item;
				}
			}
			if ( count( $query->posts ) < 20 ) {
				break;
			}
		}
		return array(
			'items' => array_slice( $items, ( $page - 1 ) * 20, 20 ),
			'page'  => $page,
			'pages' => (int) ceil( count( $items ) / 20 ),
			'total' => count( $items ),
		);
	}

	/**
	 * Clones an immutable default or authorized saved source into a private draft.
	 *
	 * @since 1.0.0
	 * @param int|string $reference Saved template ID or builtin:kind.
	 * @param string     $title Plain nonempty customer title, at most 160 bytes.
	 * @return array|WP_Error Actual new private editable definition.
	 */
	public static function vwv_clone( $reference, $title ) {
		if ( ( ! current_user_can( 'manage_vwv' ) && ! current_user_can( 'manage_own_vwv' ) ) || ! is_string( $title ) || '' === trim( $title ) || strlen( $title ) > 160 || sanitize_text_field( $title ) !== $title ) {
			return self::vwv_error( 'forbidden' );
		}
		$defaults = self::vwv_defaults();
		$source   = is_string( $reference ) && isset( $defaults[ $reference ] ) ? array( 'definition' => $defaults[ $reference ] ) : self::vwv_get( $reference );
		if ( is_wp_error( $source ) ) {
			return $source;
		}
		$definition                   = $source['definition'];
		$definition['revision']       = 1;
		$definition['theme_override'] = false;
		$id                           = wp_insert_post(
			array(
				'post_type'   => 'vwv_template',
				'post_status' => 'private',
				'post_author' => get_current_user_id(),
				'post_title'  => $title,
			),
			true
		);
		if ( is_wp_error( $id ) ) {
			return $id;
		}
		if ( ! add_post_meta( $id, '_vwv_template', wp_slash( $definition ), true ) ) {
			return self::vwv_error( 'save' );
		}
		return self::vwv_get( $id );
	}

	/**
	 * Changes an editable clone through exact revision and metadata comparison.
	 *
	 * @since 1.0.0
	 * @param int   $id Exact managed template ID.
	 * @param array $patch Recognized editable fields; absent values remain unchanged.
	 * @param int   $expected_revision Exact revision displayed to the editor.
	 * @return array|WP_Error Accepted actual definition or explicit concurrent edit failure.
	 */
	public static function vwv_update( $id, array $patch, $expected_revision ) {
		if ( ! is_int( $expected_revision ) || $expected_revision < 1 || $expected_revision >= PHP_INT_MAX || array_diff( array_keys( $patch ), array( 'content', 'accent', 'button_color', 'button_label', 'theme_override' ) ) ) {
			return self::vwv_error();
		}
		$current = self::vwv_get( $id );
		if ( is_wp_error( $current ) ) {
			return $current;
		}
		$previous = $current['definition'];
		if ( $previous['revision'] !== $expected_revision || ( array_key_exists( 'theme_override', $patch ) && $patch['theme_override'] !== $previous['theme_override'] && ! current_user_can( 'manage_vwv' ) ) ) {
			return self::vwv_error( 'changed' );
		}
		$next             = array_merge( $previous, $patch );
		$next['revision'] = $expected_revision + 1;
		$next             = self::vwv_validate( $next );
		if ( is_wp_error( $next ) ) {
			return $next;
		}
		if ( ! update_metadata( 'post', $id, '_vwv_template', wp_slash( $next ), $previous ) ) {
			return self::vwv_error( 'changed' );
		}
		return self::vwv_get( $id );
	}

	/**
	 * Loads only a contained active-theme HTML override with the same validator.
	 *
	 * @since 1.0.0
	 * @param array $definition Previously validated managed definition.
	 * @return array|WP_Error Effective safe definition or unavailable override.
	 */
	private static function vwv_theme( array $definition ) {
		if ( ! $definition['theme_override'] ) {
			return $definition;
		}
		$root = realpath( get_stylesheet_directory() );
		$file = false === $root ? false : realpath( $root . '/vaultweave/templates/' . $definition['kind'] . '.html' );
		if ( false === $root || false === $file || ! str_starts_with( wp_normalize_path( $file ), trailingslashit( wp_normalize_path( $root ) ) ) || ! is_file( $file ) || ! is_readable( $file ) ) {
			return self::vwv_error( 'override' );
		}
		try {
			$stream = new SplFileObject( $file, 'rb' );
			if ( $stream->getSize() > 65536 ) {
				return self::vwv_error( 'override' );
			}
			$content = $stream->fread( 65537 );
		} catch ( RuntimeException $exception ) {
			return self::vwv_error( 'override' );
		}
		$definition['content'] = $content;
		return self::vwv_validate( $definition );
	}

	/**
	 * Chooses black or white text using actual relative luminance.
	 *
	 * @since 1.0.0
	 * @param string $color Validated six-digit hex background.
	 * @return string Readable foreground with the greater contrast ratio.
	 */
	private static function vwv_foreground( $color ) {
		$channels = array();
		foreach ( array( 1, 3, 5 ) as $offset ) {
			$value      = hexdec( substr( $color, $offset, 2 ) ) / 255;
			$channels[] = $value <= 0.04045 ? $value / 12.92 : pow( ( $value + 0.055 ) / 1.055, 2.4 );
		}
		$luminance = 0.2126 * $channels[0] + 0.7152 * $channels[1] + 0.0722 * $channels[2];
		$white     = 1.05 / ( $luminance + 0.05 );
		$black     = ( $luminance + 0.05 ) / 0.05;
		return $black >= $white ? '#000000' : '#FFFFFF';
	}

	/**
	 * Validates a same-site exact-file delivery URL, never a storage URL.
	 *
	 * @since 1.0.0
	 * @param string $url Trusted resolver's proposed controlled route.
	 * @param int    $file Exact rendered file ID.
	 * @return string Valid route or empty unavailable action.
	 */
	private static function vwv_url( $url, $file ) {
		if ( ! is_string( $url ) || strlen( $url ) > 4096 ) {
			return '';
		}
		$parts = wp_parse_url( $url );
		$home  = wp_parse_url( home_url( '/' ) );
		if ( ! is_array( $parts ) || ! is_array( $home ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['fragment'] ) || ( $parts['scheme'] ?? '' ) !== ( $home['scheme'] ?? '' ) || ( $parts['host'] ?? '' ) !== ( $home['host'] ?? '' ) || ( $parts['port'] ?? null ) !== ( $home['port'] ?? null ) || ( $parts['path'] ?? '/' ) !== ( $home['path'] ?? '/' ) ) {
			return '';
		}
		parse_str( $parts['query'] ?? '', $query );
		if ( ( $query['vwv_download'] ?? null ) !== (string) $file || array_diff( array_keys( $query ), array( 'vwv_download', 'vwv_member', 'vwv_version', 'vwv_grant', 'vwv_token', 'vwv_inline' ) ) ) {
			return '';
		}
		foreach ( $query as $value ) {
			if ( ! is_string( $value ) ) {
				return '';
			}
		}
		return esc_url_raw( $url );
	}

	/**
	 * Expands each original text node once, never parsing inserted values again.
	 *
	 * @since 1.0.0
	 * @param DOMDocument $document Active fragment document.
	 * @param DOMNode     $node Original text node.
	 * @param array       $values Plain text token values.
	 * @param array       $button Validated label/url/background/foreground values.
	 */
	private static function vwv_expand( DOMDocument $document, DOMNode $node, array $values, array $button ) {
		$parts    = preg_split( '/(\{\{[^{}]*\}\})/', $node->nodeValue, -1, PREG_SPLIT_DELIM_CAPTURE );
		$fragment = $document->createDocumentFragment();
		foreach ( $parts as $part ) {
			if ( '{{download.button}}' === $part ) {
				if ( 'package' === ( $button['action'] ?? '' ) ) {
					$control = $document->createElement( 'button' );
					$control->setAttribute( 'type', 'button' );
					$control->setAttribute( 'class', 'vwv-template-button' );
					$control->setAttribute( 'data-vwv-package-all', '' );
					$control->setAttribute( 'disabled', '' );
					$control->setAttribute( 'style', 'display:inline-block;padding:10px 16px;border-radius:3px;background-color:' . $button['background'] . ';color:' . $button['foreground'] . ';' );
					$control->appendChild( $document->createTextNode( $button['label'] ) );
					$fragment->appendChild( $control );
					continue;
				}
				if ( '' === $button['url'] ) {
					$fragment->appendChild( $document->createTextNode( __( 'Download unavailable.', 'vaultweave' ) ) );
					continue;
				}
				$anchor = $document->createElement( 'a' );
				$anchor->setAttribute( 'class', 'vwv-template-button' );
				$anchor->setAttribute( 'href', $button['url'] );
				$anchor->setAttribute( 'style', 'display:inline-block;padding:10px 16px;border-radius:3px;text-decoration:none;background-color:' . $button['background'] . ';color:' . $button['foreground'] . ';' );
				$anchor->setAttribute( 'rel', 'nofollow noreferrer' );
				$anchor->appendChild( $document->createTextNode( $button['label'] ) );
				$fragment->appendChild( $anchor );
			} else {
				$key = str_starts_with( $part, '{{' ) ? substr( $part, 2, -2 ) : '';
				$fragment->appendChild( $document->createTextNode( array_key_exists( $key, $values ) ? $values[ $key ] : $part ) );
			}
		}
		$node->parentNode->replaceChild( $fragment, $node );
	}

	/**
	 * Resolves one original validated definition for its actual file owner.
	 *
	 * @since 1.0.0
	 * @param int|string $reference Persisted or built-in template reference.
	 * @param int        $file Actual file ID.
	 * @return array|WP_Error Validated definition or refusal.
	 */
	private static function vwv_definition( $reference, $file ) {
		$defaults = self::vwv_defaults();
		if ( is_string( $reference ) && isset( $defaults[ $reference ] ) ) {
			$definition = $defaults[ $reference ];
		} elseif ( is_int( $reference ) && $reference > 0 && 'vwv_template' === get_post_type( $reference ) ) {
			$rows = get_post_meta( $reference, '_vwv_template', false );
			if ( 1 !== count( $rows ) || ! is_array( $rows[0] ) ) {
				return self::vwv_error( 'state' );
			}
			$definition = self::vwv_validate( $rows[0] );
			if ( is_wp_error( $definition ) ) {
				return $definition;
			}
			$owner = (int) get_post_field( 'post_author', $reference );
			if ( $owner < 1 || ( (int) get_post_field( 'post_author', $file ) !== $owner && ! user_can( $owner, 'manage_vwv' ) ) ) {
				return self::vwv_error( 'forbidden' );
			}
		} else {
			return self::vwv_error();
		}
		return $definition;
	}

	/**
	 * Expands a validated definition through the original shared DOM renderer.
	 *
	 * @since 1.0.0
	 * @param array      $definition Original validated and themed definition.
	 * @param array      $values Private, purpose-derived token strings.
	 * @param array|null $package_record Original package action record or null.
	 * @param string     $url Original controlled URL or empty unavailable URL.
	 * @return string|WP_Error Escaped fragment or refusal.
	 */
	private static function vwv_fragment( array $definition, array $values, $package_record, $url ) {
		$parsed = self::vwv_document( $definition['content'] );
		if ( is_wp_error( $parsed ) ) {
			return $parsed;
		}
		list( $document, $root ) = $parsed;
		$xpath                   = new DOMXPath( $document );
		$nodes                   = iterator_to_array( $xpath->query( './/text()', $root ) );
		$button                  = array(
			'action'     => null !== $package_record ? 'package' : '',
			'url'        => $url,
			'label'      => $definition['button_label'],
			'background' => $definition['button_color'],
			'foreground' => self::vwv_foreground( $definition['button_color'] ),
		);
		foreach ( $nodes as $node ) {
			self::vwv_expand( $document, $node, $values, $button );
		}
		return '<section class="vwv-template vwv-template-' . esc_attr( $definition['kind'] ) . '" style="border-top:3px solid ' . esc_attr( $definition['accent'] ) . ';padding:16px;background-color:#FFFFFF;color:#17243B;font-family:system-ui,sans-serif;">' . self::vwv_html( $document, $root ) . '</section>';
	}

	/**
	 * Derives current pending consent facts from the original durable authority.
	 *
	 * Native getters and provider preparation remain hookful and cached. This
	 * outside-CAS comparison is not an atomic native observation or byte grant.
	 *
	 * @since 1.0.0
	 * @param string $subscription Persisted subscription ID.
	 * @param string $revision Exact persisted revision.
	 * @return array|WP_Error Private comparison facts, never a public record.
	 */
	private static function vwv_consent_context( string $subscription, string $revision ) {
		if ( ! is_callable( array( 'VWV_Workflows', 'vwv_subscription_payload' ) ) || ! is_callable( array( 'VWV_Template_Runtime', 'vwv_has_assignment' ) ) ) {
			return self::vwv_error( 'state' );
		}
		$model = VWV_Workflows::vwv_subscription_payload( $subscription, $revision );
		$state = VWV_Admission::vwv_read();
		$row   = is_wp_error( $state ) ? null : ( $state['workflows']['subscriptions'][ $subscription ] ?? null );
		if ( is_wp_error( $model ) || ! is_array( $row ) || 'pending' !== ( $row['status'] ?? null ) || 'file' !== ( $row['kind'] ?? null ) || ( $row['revision'] ?? null ) !== $revision || ! is_int( $row['target'] ?? null ) || $row['target'] < 1 || ! is_int( $row['user'] ?? null ) || $row['user'] < 1 ) {
			return self::vwv_error( 'forbidden' );
		}
		$record  = VWV_Store::vwv_record( $row['target'] );
		$account = get_userdata( $row['user'] );
		if ( is_wp_error( $record ) || 'pending_review' !== ( $record['status'] ?? null ) || ! $account instanceof WP_User || (int) $account->ID !== $row['user'] || ! is_string( $account->display_name ) || ! is_string( $record['title'] ?? null ) || ( $model['recipient'] ?? null ) !== strtolower( $account->user_email ) || ( $model['revision'] ?? null ) !== $revision || ! is_string( $model['code'] ?? null ) || true !== VWV_Template_Runtime::vwv_has_assignment( 'email', $row['target'] ) || VWV_Store::vwv_record( $row['target'] ) !== $record ) {
			return self::vwv_error( 'forbidden' );
		}

		$native = array();
		foreach ( array( $account, wp_get_current_user() ) as $identity ) {
			$fields = $identity instanceof WP_User ? get_object_vars( $identity ) : array();
			if ( ! is_object( $fields['data'] ?? null ) ) {
				return self::vwv_error( 'context' );
			}
			$fields['data'] = get_object_vars( $fields['data'] );
			$native[]       = $fields;
		}
		$reference = $record['template']['references']['email'];
		$name      = sanitize_text_field( $account->display_name );
		$title     = sanitize_text_field( $record['title'] );
		/* translators: %s: The current subscription verification code. */
		$message = sprintf( __( 'Your VaultWeave verification code is: %s', 'vaultweave' ), $model['code'] );
		foreach ( array( $name, $title, $message ) as $value ) {
			if ( strlen( $value ) > 8192 || wp_check_invalid_utf8( $value, true ) !== $value ) {
				return self::vwv_error( 'context' );
			}
		}
		return array(
			'state'     => $state,
			'model'     => $model,
			'record'    => $record,
			'file'      => $row['target'],
			'reference' => $reference,
			'native'    => $native,
			'session'   => wp_get_session_token(),
			'cookies'   => $_COOKIE ?? null,
			'values'    => array(
				'file.title'       => $title,
				'file.description' => '',
				'file.version'     => '',
				'file.owner'       => '',
				'recipient.name'   => $name,
				'message'          => $message,
			),
		);
	}

	/**
	 * Renders only a genuine pending first-publication confirmation selection.
	 *
	 * The existing Workflows payload enforces executor identity, current named
	 * pending Policy and native provider observations. No caller metadata or
	 * download authority is accepted. Current facts and the themed definition
	 * must remain exact across rendering; unsupported observations refuse.
	 *
	 * @since 1.0.0
	 * @param string $subscription Persisted subscription ID.
	 * @param string $revision Exact persisted revision.
	 * @return string|WP_Error Selected private email fragment or refusal.
	 */
	public static function vwv_publication_consent( string $subscription, string $revision ) {
		$context = self::vwv_consent_context( $subscription, $revision );
		if ( is_wp_error( $context ) ) {
			return $context;
		}
		$definition = self::vwv_definition( $context['reference'], $context['file'] );
		$definition = is_wp_error( $definition ) ? $definition : self::vwv_theme( $definition );
		if ( is_wp_error( $definition ) || 'email' !== $definition['kind'] ) {
			return self::vwv_error( 'context' );
		}
		$html    = self::vwv_fragment( $definition, $context['values'], null, '' );
		$current = self::vwv_definition( $context['reference'], $context['file'] );
		$current = is_wp_error( $current ) ? $current : self::vwv_theme( $current );
		$after   = self::vwv_consent_context( $subscription, $revision );
		if ( is_wp_error( $html ) || is_wp_error( $after ) || $after !== $context || $current !== $definition || time() >= $after['state']['workflows']['subscriptions'][ $subscription ]['expires'] ) {
			return self::vwv_error( 'context' );
		}
		return $html;
	}

	/**
	 * Renders actual permitted metadata and independently authorized actions.
	 *
	 * @since 1.0.0
	 * @param int|string $reference Saved template ID or builtin:kind.
	 * @param int        $file Actual file ID.
	 * @param int        $user Actual viewer ID or zero for guest.
	 * @param callable   $resolver Trusted PHP integration callback, never browser supplied.
	 * @return string|WP_Error Safe HTML or nondisclosing template/access failure.
	 */
	public static function vwv_render( $reference, $file, $user, $resolver ) {
		if ( ! is_int( $file ) || $file < 1 || ! is_int( $user ) || $user < 0 || ! is_callable( $resolver ) ) {
			return self::vwv_error();
		}
		$definition = self::vwv_definition( $reference, $file );
		if ( is_wp_error( $definition ) ) {
			return $definition;
		}
		if ( get_current_user_id() === $user ) {
			$prepared = is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ? VWV_Commerce_Runtime::vwv_prepare_consumer( array( $file ) ) : new WP_Error( 'vwv_purchase_unavailable', __( 'Current paid access preparation is unavailable.', 'vaultweave' ) );
			if ( is_wp_error( $prepared ) ) {
				return $prepared;
			}
		}
		$dto = VWV_Policy::vwv_public_record( $file, $user );
		if ( is_wp_error( $dto ) ) {
			return self::vwv_error( 'forbidden' );
		}
		$definition = self::vwv_theme( $definition );
		if ( is_wp_error( $definition ) ) {
			return $definition;
		}
		$resolved = call_user_func( $resolver, $file, $user, $definition['kind'] );
		if ( is_wp_error( $resolved ) ) {
			return $resolved;
		}
		if ( ! is_array( $resolved ) || array_diff( array_keys( $resolved ), array( 'context', 'url', 'recipient_name', 'message', 'action' ) ) || ( array_key_exists( 'context', $resolved ) && ! is_array( $resolved['context'] ) ) ) {
			return self::vwv_error( 'context' );
		}
		$package_record = null;
		if ( array_key_exists( 'action', $resolved ) ) {
			if ( 'package' !== $resolved['action'] || 'package' !== $definition['kind'] || get_current_user_id() !== $user || ! is_callable( array( 'VWV_Packages', 'vwv_validate' ) ) || ! is_callable( array( 'VWV_Store', 'vwv_record' ) ) ) {
				return self::vwv_error( 'context' );
			}
			$package_record = VWV_Store::vwv_record( $file );
			$package        = is_array( $package_record ) ? ( $package_record['integration']['package'] ?? null ) : null;
			if ( ! is_array( $package ) || 'protected' !== ( $package_record['status'] ?? '' ) || is_wp_error( VWV_Packages::vwv_validate( $package ) ) ) {
				return self::vwv_error( 'context' );
			}
		}
		foreach ( array( 'url', 'recipient_name', 'message' ) as $key ) {
			if ( array_key_exists( $key, $resolved ) && ( ! is_string( $resolved[ $key ] ) || strlen( $resolved[ $key ] ) > 8192 || wp_check_invalid_utf8( $resolved[ $key ], true ) !== $resolved[ $key ] ) ) {
				return self::vwv_error( 'context' );
			}
		}
		$url    = null === $package_record && true === VWV_Policy::vwv_check( $file, $user, $resolved['context'] ?? array() ) ? self::vwv_url( $resolved['url'] ?? $dto['url'], $file ) : '';
		$values = array(
			'file.title'       => $dto['title'],
			'file.description' => wp_strip_all_tags( $dto['description'] ),
			'file.version'     => $dto['version'],
			'file.owner'       => $dto['owner'],
			'recipient.name'   => $resolved['recipient_name'] ?? '',
			'message'          => $resolved['message'] ?? '',
		);
		$html   = self::vwv_fragment( $definition, $values, $package_record, $url );
		if ( is_wp_error( $html ) ) {
			return $html;
		}
		if ( null !== $package_record && ( get_current_user_id() !== $user || VWV_Store::vwv_record( $file ) !== $package_record ) ) {
			return self::vwv_error( 'context' );
		}
		return $html;
	}

	/**
	 * Returns the exact safe renderer output for local KSES composition.
	 *
	 * @since 1.0.0
	 * @return array Supported tags and generated attributes without event handlers.
	 */
	public static function vwv_allowed_html() {
		$allowed = array();
		foreach ( array( 'div', 'section', 'span', 'p', 'h2', 'h3', 'h4', 'strong', 'em', 'ul', 'ol', 'li', 'br', 'blockquote', 'hr' ) as $tag ) {
			$allowed[ $tag ] = array( 'class' => true );
		}
		$allowed['section']['style'] = true;
		$allowed['a']                = array(
			'class' => true,
			'href'  => true,
			'style' => true,
			'rel'   => true,
		);
		$allowed['button']           = array(
			'type'                 => true,
			'class'                => true,
			'style'                => true,
			'data-vwv-package-all' => true,
			'disabled'             => true,
		);
		return $allowed;
	}

	/**
	 * Previews a managed definition through the same actual-file engine.
	 *
	 * @since 1.0.0
	 * @param int|string $reference Saved managed ID or builtin:kind.
	 * @param int        $file Actual current file ID.
	 * @param callable   $resolver Trusted current-request server integration callback.
	 * @return string|WP_Error Same safe render result or management denial.
	 */
	public static function vwv_preview( $reference, $file, $resolver ) {
		if ( ( ! current_user_can( 'manage_vwv' ) && ! current_user_can( 'manage_own_vwv' ) ) || ( is_int( $reference ) && ! self::vwv_manage( $reference ) ) ) {
			return self::vwv_error( 'forbidden' );
		}
		$html = self::vwv_render( $reference, $file, get_current_user_id(), $resolver );
		if ( is_wp_error( $html ) ) {
			return $html;
		}
		return '<div class="vwv-template-preview" role="region" tabindex="0" aria-label="' . esc_attr__( 'Template preview', 'vaultweave' ) . '" data-vwv-scroll-native="' . esc_attr__( 'Native scrolling is available.', 'vaultweave' ) . '" data-vwv-scroll-enhanced="' . esc_attr__( 'Enhanced scrolling is available.', 'vaultweave' ) . '">' . $html . '<p data-vwv-scroll-status>' . esc_html__( 'Native scrolling is available.', 'vaultweave' ) . '</p></div>';
	}
}
