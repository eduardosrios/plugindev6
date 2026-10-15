<?php
/**
 * Bounded native recipient stamping into an explicitly raster PDF derivative.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Preserves protected originals and never returns an unstamped fallback.
 *
 * @since 1.0.0
 */
final class VWV_PDF {

	/**
	 * Creates a new private raster PDF bearing recipient text and optional image.
	 *
	 * The caller authorizes the source and supplies a licensed local TTF font.
	 * All PDF text, vector data, forms, annotations and signatures are rasterized;
	 * their interactive/searchable/signature semantics are not preserved.
	 *
	 * @since 1.0.0
	 * @param string $source Trusted absolute local PDF source.
	 * @param string $destination New absolute PDF path in a server-denied folder.
	 * @param array  $stamp Lines, font, optional local image and watermark text.
	 * @param array  $limits Optional explicit bounded native-processing budgets.
	 * @return array|WP_Error Complete derivative metadata or truthful safe failure.
	 */
	public static function vwv_stamp( string $source, string $destination, array $stamp, array $limits = array() ): array|WP_Error {
		if ( ! extension_loaded( 'imagick' ) || ! class_exists( 'Imagick' ) ) {
			return self::vwv_error( 'dependency' );
		}
		$budgets  = array(
			'input_bytes'  => 16777216,
			'output_bytes' => 33554432,
			'pages'        => 10,
			'dpi'          => 96,
			'dimension'    => 4096,
			'page_pixels'  => 8388608,
			'total_pixels' => 33554432,
			'seconds'      => 20,
		);
		$ceilings = array(
			'input_bytes'  => 33554432,
			'output_bytes' => 67108864,
			'pages'        => 20,
			'dpi'          => 144,
			'dimension'    => 4096,
			'page_pixels'  => 12582912,
			'total_pixels' => 83886080,
			'seconds'      => 30,
		);
		foreach ( $budgets as $name => $default ) {
			$value = $limits[ $name ] ?? $default;
			if ( ! is_int( $value ) || ( 'dpi' === $name ? 72 : 1 ) > $value || $ceilings[ $name ] < $value ) {
				return self::vwv_error( 'limits' );
			}
			$budgets[ $name ] = $value;
		}
		$source_path = self::vwv_local( $source, $budgets['input_bytes'] );
		$font_path   = self::vwv_local( $stamp['font'] ?? '', 8388608 );
		$directory   = self::vwv_absolute( $destination ) ? realpath( dirname( $destination ) ) : false;
		$name        = basename( str_replace( '\\', '/', $destination ) );
		if ( is_wp_error( $source_path ) ) {
			return $source_path;
		}
		if ( is_wp_error( $font_path ) ) {
			return self::vwv_error( 'font' );
		}
		if ( false === $directory || ! is_dir( $directory ) || ! preg_match( '/^[A-Za-z0-9][A-Za-z0-9_.-]{0,155}\.pdf$/D', $name ) || file_exists( $destination ) || is_link( $destination ) ) {
			return self::vwv_error( 'destination' );
		}
		$lines     = $stamp['lines'] ?? null;
		$watermark = $stamp['watermark'] ?? '';
		if ( ! is_array( $lines ) || ! array_is_list( $lines ) || empty( $lines ) || 4 < count( $lines ) || ! self::vwv_text( $watermark, 120 ) ) {
			return self::vwv_error( 'text' );
		}
		foreach ( $lines as $line ) {
			if ( ! self::vwv_text( $line, 400 ) || '' === trim( $line ) ) {
				return self::vwv_error( 'text' );
			}
		}
		$image_path = null;
		if ( isset( $stamp['image'] ) && '' !== $stamp['image'] ) {
			$image_path = self::vwv_local( $stamp['image'], 2097152 );
			if ( is_wp_error( $image_path ) ) {
				return self::vwv_error( 'image' );
			}
		}
		$resources     = array();
		$pdf           = null;
		$mark          = null;
		$check         = null;
		$partial       = '';
		$partial_owned = false;
		$filesystem    = self::vwv_filesystem();
		$start         = microtime( true );
		try {
			$reader = new SplFileObject( $source_path['path'], 'rb' );
			if ( '%PDF-' !== $reader->fread( 5 ) ) {
				return self::vwv_error( 'format' );
			}
			$reader     = null;
			$font       = new SplFileObject( $font_path['path'], 'rb' );
			$font_bytes = $font->fread( 8388609 );
			$font       = null;
			if ( ! self::vwv_font( $font_bytes, implode( '', $lines ) . $watermark ) ) {
				return self::vwv_error( 'glyphs' );
			}
			$before = hash_file( 'sha256', $source_path['path'] );
			if ( ! is_string( $before ) ) {
				return self::vwv_error( 'source' );
			}
			$requested = array(
				Imagick::RESOURCETYPE_MEMORY => 67108864,
				Imagick::RESOURCETYPE_MAP    => 67108864,
				Imagick::RESOURCETYPE_DISK   => 134217728,
				Imagick::RESOURCETYPE_THREAD => 1,
				Imagick::RESOURCETYPE_TIME   => $budgets['seconds'],
				Imagick::RESOURCETYPE_WIDTH  => $budgets['dimension'],
				Imagick::RESOURCETYPE_HEIGHT => $budgets['dimension'],
				Imagick::RESOURCETYPE_AREA   => $budgets['page_pixels'],
				Imagick::RESOURCETYPE_FILE   => 32,
			);
			foreach ( $requested as $type => $value ) {
				$old                = Imagick::getResourceLimit( $type );
				$resources[ $type ] = $old;
				$bounded            = Imagick::RESOURCETYPE_TIME === $type && 0 === $old ? $value : min( $value, $old );
				if ( ! Imagick::setResourceLimit( $type, $bounded ) ) {
					return self::vwv_error( 'resources' );
				}
			}
			$pdf = new Imagick();
			$pdf->setResolution( $budgets['dpi'], $budgets['dpi'] );
			$pdf->setOption( 'pdf:stop-on-error', 'true' );
			$pdf->readImage( 'pdf:' . $source_path['path'] . '[0-' . $budgets['pages'] . ']' );
			$count = $pdf->getNumberImages();
			if ( 1 > $count || $budgets['pages'] < $count ) {
				return self::vwv_error( 'pages' );
			}
			if ( null !== $image_path ) {
				$probe     = new SplFileObject( $image_path['path'], 'rb' );
				$signature = $probe->fread( 8 );
				$probe     = null;
				$format    = str_starts_with( $signature, "\x89PNG\r\n\x1a\n" ) ? 'png' : ( str_starts_with( $signature, "\xff\xd8\xff" ) ? 'jpeg' : '' );
				if ( '' === $format ) {
					return self::vwv_error( 'image' );
				}
				$mark = new Imagick();
				$mark->pingImage( $format . ':' . $image_path['path'] );
				if ( 1 !== $mark->getNumberImages() || 1048576 < $mark->getImageWidth() * $mark->getImageHeight() ) {
					return self::vwv_error( 'image' );
				}
				$mark->clear();
				$mark->readImage( $format . ':' . $image_path['path'] );
			}
			$total = 0;
			foreach ( $pdf as $page ) {
				$page->setImageBackgroundColor( new ImagickPixel( 'white' ) );
				$page->setImageAlphaChannel( Imagick::ALPHACHANNEL_REMOVE );
				$page->transformImageColorspace( Imagick::COLORSPACE_SRGB );
				$page->setImageType( Imagick::IMGTYPE_TRUECOLOR );
				$width  = $page->getImageWidth();
				$height = $page->getImageHeight();
				$pixels = $width * $height;
				$total += $pixels;
				if ( 320 > $width || 240 > $height || $budgets['dimension'] < max( $width, $height ) || $budgets['page_pixels'] < $pixels || $budgets['total_pixels'] < $total || $budgets['seconds'] < microtime( true ) - $start ) {
					return self::vwv_error( 'budget' );
				}
				$result = self::vwv_overlay( $page, $lines, $watermark, $font_path['path'], $mark, $budgets['dpi'] );
				if ( is_wp_error( $result ) ) {
					return $result;
				}
				$page->stripImage();
				$page->setImagePage( 0, 0, 0, 0 );
				$page->setImageFormat( 'pdf' );
				$page->setImageCompression( Imagick::COMPRESSION_JPEG );
				$page->setImageCompressionQuality( 90 );
			}
			$partial       = $directory . DIRECTORY_SEPARATOR . '.vwv-pdf-' . bin2hex( random_bytes( 16 ) ) . '.partial';
			$reservation   = new SplFileObject( $partial, 'x+b' );
			$partial_owned = true;
			$reservation   = null;
			if ( ! $filesystem->chmod( $partial, 0600 ) || ! $pdf->writeImages( 'pdf:' . $partial, true ) ) {
				return self::vwv_error( 'write' );
			}
			clearstatcache( true, $partial );
			$bytes = filesize( $partial );
			if ( false === $bytes || 1 > $bytes || $budgets['output_bytes'] < $bytes || $budgets['seconds'] < microtime( true ) - $start ) {
				return self::vwv_error( 'budget' );
			}
			$check = new Imagick();
			$check->setResolution( 36, 36 );
			$check->setOption( 'pdf:stop-on-error', 'true' );
			$check->pingImage( 'pdf:' . $partial . '[0-' . $budgets['pages'] . ']' );
			$after  = hash_file( 'sha256', $source_path['path'] );
			$digest = hash_file( 'sha256', $partial );
			if ( $count !== $check->getNumberImages() || ! is_string( $after ) || ! is_string( $digest ) || ! hash_equals( $before, $after ) || ! $filesystem->chmod( $partial, 0600 ) || $budgets['seconds'] < microtime( true ) - $start ) {
				return self::vwv_error( 'integrity' );
			}
			$target = $directory . DIRECTORY_SEPARATOR . $name;
			if ( file_exists( $target ) || is_link( $target ) || ! link( $partial, $target ) ) {
				return self::vwv_error( 'publish' );
			}
			return array(
				'path'                 => $target,
				'pages'                => $count,
				'size'                 => $bytes,
				'sha256'               => $digest,
				'source_sha256'        => $before,
				'source_unchanged'     => true,
				'rasterized'           => true,
				'searchable'           => false,
				'interactive'          => false,
				'signatures_preserved' => false,
			);
		} catch ( Throwable $exception ) {
			return self::vwv_error( 'native' );
		} finally {
			foreach ( array( $check, $mark, $pdf ) as $image ) {
				if ( $image instanceof Imagick ) {
					$image->clear();
				}
			}
			foreach ( $resources as $type => $value ) {
				Imagick::setResourceLimit( $type, $value );
			}
			if ( $partial_owned && '' !== $partial && is_file( $partial ) ) {
				$filesystem->delete( $partial, false, 'f' );
			}
		}
	}

	/**
	 * Draws readable recipient attribution and an optional diagonal watermark.
	 *
	 * @since 1.0.0
	 * @param Imagick      $page Native raster page.
	 * @param array        $lines Required recipient lines.
	 * @param string       $watermark Optional visible watermark.
	 * @param string       $font Approved local font path.
	 * @param Imagick|null $mark Optional validated local image.
	 * @param int          $dpi Render resolution.
	 * @return true|WP_Error Complete overlay or text-fit failure.
	 */
	private static function vwv_overlay( Imagick $page, array $lines, string $watermark, string $font, ?Imagick $mark, int $dpi ): true|WP_Error {
		$width       = $page->getImageWidth();
		$height      = $page->getImageHeight();
		$scale       = $dpi / 96;
		$margin      = max( 12, (int) round( 24 * $scale ) );
		$image_width = null === $mark ? 0 : (int) round( 96 * $scale );
		$available   = $width - 2 * $margin - $image_width - ( 0 < $image_width ? $margin : 0 );
		$draw        = new ImagickDraw();
		$draw->setStrokeOpacity( 0 );
		$draw->setTextUnderColor( new ImagickPixel( 'transparent' ) );
		$draw->setFont( $font );
		$draw->setTextEncoding( 'UTF-8' );
		$size    = 15 * $scale;
		$minimum = 11 * $scale;
		while ( true ) {
			$draw->setFontSize( $size );
			$fits = true;
			foreach ( $lines as $line ) {
				$metrics = $page->queryFontMetrics( $draw, $line );
				if ( ! is_array( $metrics ) || $available < $metrics['textWidth'] ) {
					$fits = false;
					break;
				}
			}
			if ( $fits ) {
				break;
			}
			$size -= 0.5;
			if ( $minimum > $size ) {
				return self::vwv_error( 'fit' );
			}
		}
		$line_height = (int) ceil( $size * 1.5 );
		$band_height = max( $line_height * count( $lines ), null === $mark ? 0 : (int) round( 64 * $scale ) ) + 2 * $margin;
		if ( $height / 3 < $band_height ) {
			return self::vwv_error( 'fit' );
		}
		$draw->setFillColor( new ImagickPixel( 'rgba(255,255,255,0.96)' ) );
		$draw->rectangle( 0, $height - $band_height, $width, $height );
		$page->drawImage( $draw );
		$draw->clear();
		$draw = new ImagickDraw();
		$draw->setStrokeOpacity( 0 );
		$draw->setTextUnderColor( new ImagickPixel( 'transparent' ) );
		$draw->setFont( $font );
		$draw->setTextEncoding( 'UTF-8' );
		$draw->setFontSize( $size );
		$draw->setFillColor( new ImagickPixel( '#17212f' ) );
		$x = $margin + $image_width + ( 0 < $image_width ? $margin : 0 );
		$y = $height - $band_height + $margin + $line_height;
		foreach ( $lines as $line ) {
			$page->annotateImage( $draw, $x, $y, 0, $line );
			$y += $line_height;
		}
		if ( null !== $mark ) {
			$copy = clone $mark;
			$copy->thumbnailImage( $image_width, (int) round( 64 * $scale ), true );
			$page->compositeImage( $copy, Imagick::COMPOSITE_OVER, $margin, $height - $band_height + $margin );
			$copy->clear();
		}
		if ( '' !== $watermark ) {
			$water_size = 36 * $scale;
			$draw->setFontSize( $water_size );
			$metrics = $page->queryFontMetrics( $draw, $watermark );
			if ( ! is_array( $metrics ) || 0 >= $metrics['textWidth'] ) {
				return self::vwv_error( 'fit' );
			}
			if ( $width * 0.7 < $metrics['textWidth'] ) {
				$water_size *= $width * 0.7 / $metrics['textWidth'];
				$draw->setFontSize( $water_size );
				$metrics = $page->queryFontMetrics( $draw, $watermark );
			}
			if ( 12 * $scale > $water_size ) {
				return self::vwv_error( 'fit' );
			}
			$draw->setFillColor( new ImagickPixel( 'rgba(16,71,220,0.20)' ) );
			$page->annotateImage( $draw, ( $width - $metrics['textWidth'] ) / 2, $height * 0.5, -24, $watermark );
		}
		$draw->clear();
		return true;
	}

	/**
	 * Rejects controls and ImageMagick text-expansion syntax without rewriting names.
	 *
	 * @since 1.0.0
	 * @param mixed $text Exact recipient data.
	 * @param int   $maximum Maximum UTF-8 bytes.
	 * @return bool Whether literal LTR text can be drawn without coder expansion.
	 */
	private static function vwv_text( mixed $text, int $maximum ): bool {
		return is_string( $text ) && $maximum >= strlen( $text ) && 1 === preg_match( '//u', $text ) && ! preg_match( '/[\x00-\x1f\x7f%\\\\]/u', $text ) && ! str_starts_with( $text, '@' );
	}

	/**
	 * Verifies every Unicode glyph in the supplied font's supported cmap table.
	 *
	 * @since 1.0.0
	 * @param string $bytes Bounded TrueType/OpenType font bytes.
	 * @param string $text Exact previously validated UTF-8 text.
	 * @return bool Whether every codepoint maps to a non-missing glyph.
	 */
	private static function vwv_font( string $bytes, string $text ): bool {
		if ( 12 > strlen( $bytes ) || ! in_array( substr( $bytes, 0, 4 ), array( "\x00\x01\x00\x00", 'OTTO' ), true ) ) {
			return false;
		}
		$tables = self::vwv_uint( $bytes, 4, 2 );
		if ( null === $tables || 256 < $tables ) {
			return false;
		}
		$cmap = null;
		for ( $index = 0; $index < $tables; ++$index ) {
			$record = 12 + 16 * $index;
			if ( 'cmap' === substr( $bytes, $record, 4 ) ) {
				$offset = self::vwv_uint( $bytes, $record + 8, 4 );
				$length = self::vwv_uint( $bytes, $record + 12, 4 );
				if ( null === $offset || null === $length || strlen( $bytes ) < $offset + $length ) {
					return false;
				}
				$cmap = substr( $bytes, $offset, $length );
				break;
			}
		}
		if ( null === $cmap ) {
			return false;
		}
		$count = self::vwv_uint( $cmap, 2, 2 );
		if ( null === $count || 64 < $count ) {
			return false;
		}
		$chosen = null;
		$format = null;
		for ( $index = 0; $index < $count; ++$index ) {
			$record   = 4 + 8 * $index;
			$platform = self::vwv_uint( $cmap, $record, 2 );
			$encoding = self::vwv_uint( $cmap, $record + 2, 2 );
			$offset   = self::vwv_uint( $cmap, $record + 4, 4 );
			if ( null === $offset || ( 0 !== $platform && ! ( 3 === $platform && in_array( $encoding, array( 1, 10 ), true ) ) ) ) {
				continue;
			}
			$candidate = self::vwv_uint( $cmap, $offset, 2 );
			if ( 12 === $candidate || ( 4 === $candidate && null === $chosen ) ) {
				$length = self::vwv_uint( $cmap, $offset + ( 12 === $candidate ? 4 : 2 ), 12 === $candidate ? 4 : 2 );
				if ( null === $length || strlen( $cmap ) < $offset + $length ) {
					return false;
				}
				$chosen = substr( $cmap, $offset, $length );
				$format = $candidate;
			}
		}
		if ( null === $chosen ) {
			return false;
		}
		$characters = preg_split( '//u', $text, -1, PREG_SPLIT_NO_EMPTY );
		if ( ! is_array( $characters ) ) {
			return false;
		}
		foreach ( $characters as $character ) {
			$octets = array_values( unpack( 'C*', $character ) );
			$code   = $octets[0];
			if ( 1 < count( $octets ) ) {
				$code &= 2 === count( $octets ) ? 31 : ( 3 === count( $octets ) ? 15 : 7 );
				foreach ( array_slice( $octets, 1 ) as $octet ) {
					$code = ( $code << 6 ) | ( $octet & 63 );
				}
			}
			if ( ! self::vwv_glyph( $chosen, $format, $code ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Looks up an OpenType Unicode format 4 or 12 mapping with bounded offsets.
	 *
	 * @since 1.0.0
	 * @param string $table Exact cmap subtable.
	 * @param int    $format Verified 4 or 12 selector.
	 * @param int    $code Unicode codepoint.
	 * @return bool Whether a real glyph is mapped.
	 */
	private static function vwv_glyph( string $table, int $format, int $code ): bool {
		if ( 12 === $format ) {
			$count = self::vwv_uint( $table, 12, 4 );
			if ( null === $count || 65536 < $count || strlen( $table ) < 16 + $count * 12 ) {
				return false;
			}
			$low  = 0;
			$high = $count - 1;
			while ( $low <= $high ) {
				$middle = intdiv( $low + $high, 2 );
				$offset = 16 + $middle * 12;
				$start  = self::vwv_uint( $table, $offset, 4 );
				$end    = self::vwv_uint( $table, $offset + 4, 4 );
				if ( $code < $start ) {
					$high = $middle - 1;
				} elseif ( $code > $end ) {
					$low = $middle + 1;
				} else {
					return 0 < self::vwv_uint( $table, $offset + 8, 4 ) + $code - $start;
				}
			}
			return false;
		}
		$segments = self::vwv_uint( $table, 6, 2 );
		if ( null === $segments || 0 !== $segments % 2 || 16384 < $segments || 65535 < $code ) {
			return false;
		}
		$segments = intdiv( $segments, 2 );
		if ( strlen( $table ) < 16 + 8 * $segments ) {
			return false;
		}
		for ( $index = 0; $index < $segments; ++$index ) {
			$end   = self::vwv_uint( $table, 14 + 2 * $index, 2 );
			$start = self::vwv_uint( $table, 16 + 2 * $segments + 2 * $index, 2 );
			if ( $start <= $code && $code <= $end ) {
				$delta    = self::vwv_uint( $table, 16 + 4 * $segments + 2 * $index, 2 );
				$position = 16 + 6 * $segments + 2 * $index;
				$range    = self::vwv_uint( $table, $position, 2 );
				$glyph    = 0 === $range ? $code : self::vwv_uint( $table, $position + $range + 2 * ( $code - $start ), 2 );
				return null !== $glyph && ( 0 === $range || 0 !== $glyph ) && 0 !== ( ( $glyph + $delta ) & 65535 );
			}
		}
		return false;
	}

	/**
	 * Reads an unsigned big-endian font field after an exact bounds check.
	 *
	 * @since 1.0.0
	 * @param string $bytes Bounded font table.
	 * @param int    $offset Exact nonnegative offset.
	 * @param int    $length Two or four bytes.
	 * @return int|null Integer value or missing bytes.
	 */
	private static function vwv_uint( string $bytes, int $offset, int $length ): ?int {
		return 0 <= $offset && strlen( $bytes ) >= $offset + $length ? unpack( 2 === $length ? 'nvalue' : 'Nvalue', substr( $bytes, $offset, $length ) )['value'] : null;
	}

	/**
	 * Validates an absolute local path before native file access.
	 *
	 * @since 1.0.0
	 * @param mixed $path Candidate trusted local file path.
	 * @return bool Whether wrappers, controls and relative paths are absent.
	 */
	private static function vwv_absolute( mixed $path ): bool {
		return is_string( $path ) && 4096 >= strlen( $path ) && ! preg_match( '/[\x00-\x1f\x7f\[\]%]/', $path ) && ! str_contains( $path, '://' ) && (bool) preg_match( '~^(?:[A-Za-z]:[\\\\/]|/)~', $path );
	}

	/**
	 * Resolves an existing bounded ordinary file without accepting final symlinks.
	 *
	 * @since 1.0.0
	 * @param mixed $path Trusted local path.
	 * @param int   $maximum Maximum input bytes.
	 * @return array|WP_Error Internal path and size or safe failure.
	 */
	private static function vwv_local( mixed $path, int $maximum ): array|WP_Error {
		if ( ! self::vwv_absolute( $path ) || is_link( $path ) ) {
			return self::vwv_error( 'path' );
		}
		$real = realpath( $path );
		if ( false === $real || ! is_file( $real ) ) {
			return self::vwv_error( 'source' );
		}
		clearstatcache( true, $real );
		$size = filesize( $real );
		return false !== $size && 0 < $size && $maximum >= $size ? array(
			'path' => $real,
			'size' => $size,
		) : self::vwv_error( 'size' );
	}

	/**
	 * Returns the core direct local-filesystem adapter for owned partial cleanup.
	 *
	 * @since 1.0.0
	 * @return WP_Filesystem_Direct Core local filesystem object.
	 */
	private static function vwv_filesystem(): WP_Filesystem_Direct {
		if ( ! class_exists( 'WP_Filesystem_Direct' ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
			require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
		}
		return new WP_Filesystem_Direct( null );
	}

	/**
	 * Returns a safe stamping failure without an unstamped-original fallback.
	 *
	 * @since 1.0.0
	 * @param string $reason Stable dependency/input/processing reason.
	 * @return WP_Error Explicit failure preserving the original source.
	 */
	private static function vwv_error( string $reason ): WP_Error {
		return new WP_Error(
			'vwv_pdf_' . $reason,
			__( 'The recipient PDF could not be created safely. The protected original is retained.', 'vaultweave' ),
			array(
				'reason'             => $reason,
				'source_retained'    => true,
				'unstamped_fallback' => false,
			)
		);
	}
}
