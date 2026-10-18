<?php
/**
 * Current-access local semantic indices and live collections.
 *
 * @package VaultWeave
 * @since 1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Stores derived vectors privately without storing answers or remote files.
 *
 * @since 1.0.0
 */
final class VWV_Semantic {

	/**
	 * Makes deterministic bounded chunks from a complete authorized snapshot.
	 *
	 * @since 1.0.0
	 * @param array $snapshot Current internal extraction.
	 * @return array|WP_Error All chunks, or an explicit limit error.
	 */
	private static function vwv_chunks( array $snapshot ) {
		$chunks = array();
		foreach ( $snapshot['pages'] as $part => $text ) {
			$length = mb_strlen( $text, 'UTF-8' );
			for ( $start = 0; $start < $length; $start += 1600 ) {
				$excerpt = mb_substr( $text, $start, 1600, 'UTF-8' );
				if ( '' === trim( $excerpt ) ) {
					continue;
				}
				$chunks[] = array(
					'id'       => hash( 'sha256', wp_json_encode( array( $snapshot['identity'], $part, $start, $excerpt ) ) ),
					'file'     => $snapshot['file'],
					'identity' => $snapshot['identity'],
					'part'     => $part,
					'start'    => $start,
					'text'     => $excerpt,
				);
				if ( count( $chunks ) > 128 ) {
					return VWV_AI::vwv_error( 'chunk_limit' );
				}
			}
		}
		return $chunks ? $chunks : VWV_AI::vwv_error( 'empty' );
	}

	/**
	 * Reads exactly one derived-state row and detects corrupt/duplicate storage.
	 *
	 * @since 1.0.0
	 * @param int    $id File or current user ID.
	 * @param string $type Post or user metadata.
	 * @return array|WP_Error Existing state, empty when absent, or failure.
	 */
	private static function vwv_read( $id, $type = 'post' ) {
		wp_cache_delete( $id, $type . '_meta' );
		$rows = get_metadata( $type, $id, 'post' === $type ? '_vwv_semantic' : '_vwv_semantic_collections', false );
		if ( ! is_array( $rows ) || count( $rows ) > 1 || ( $rows && ( ! is_array( $rows[0] ) || 1 !== ( $rows[0]['schema'] ?? null ) || ! is_int( $rows[0]['revision'] ?? null ) || $rows[0]['revision'] < 1 ) ) ) {
			return VWV_AI::vwv_error( 'state_corrupt' );
		}
		return $rows ? $rows[0] : array();
	}

	/**
	 * Commits exact previous-value metadata and verifies the retained row.
	 *
	 * Initialization is not a lock; duplicate initial rows fail closed.
	 *
	 * @since 1.0.0
	 * @param int    $id Exact file or user ID.
	 * @param array  $previous Exact previously read state.
	 * @param array  $next Complete next state.
	 * @param string $type Post or user metadata.
	 * @return true|WP_Error Verified commit or conflict.
	 */
	private static function vwv_commit( $id, array $previous, array $next, $type = 'post' ) {
		$key     = 'post' === $type ? '_vwv_semantic' : '_vwv_semantic_collections';
		$current = self::vwv_read( $id, $type );
		if ( is_wp_error( $current ) || $current !== $previous || ( $previous && PHP_INT_MAX === $previous['revision'] ) ) {
			return VWV_AI::vwv_error( 'conflict' );
		}
		$next['schema']   = 1;
		$next['revision'] = $previous ? $previous['revision'] + 1 : 1;
		$guard            = static function ( $check, $object_id, $meta_key ) use ( $id, $key ) {
			return $object_id === $id && $meta_key === $key ? false : $check;
		};
		if ( 'user' === $type && $previous ) {
			add_filter( 'add_user_metadata', $guard, PHP_INT_MAX, 3 );
		}
		try {
			$changed = $previous ? update_metadata( $type, $id, $key, wp_slash( $next ), $previous ) : add_metadata( $type, $id, $key, wp_slash( $next ), true );
		} finally {
			if ( 'user' === $type && $previous ) {
				remove_filter( 'add_user_metadata', $guard, PHP_INT_MAX );
			}
		}
		$retained = self::vwv_read( $id, $type );
		return $changed && ! is_wp_error( $retained ) && $retained === $next ? true : VWV_AI::vwv_error( 'conflict' );
	}

	/**
	 * Validates a complete stored index against current source and configuration.
	 *
	 * @since 1.0.0
	 * @param array $state Stored state.
	 * @param array $snapshot Current authorized snapshot.
	 * @param array $config Current configuration.
	 * @param bool  $ready Whether a query-ready index is required.
	 * @return true|WP_Error Exact usable state or failure.
	 */
	private static function vwv_validate( array $state, array $snapshot, array $config, $ready = false ) {
		$chunks = self::vwv_chunks( $snapshot );
		if ( is_wp_error( $chunks ) || 1 !== ( $state['schema'] ?? null ) || ! is_int( $state['revision'] ?? null ) || $state['revision'] < 1 || ( $state['identity'] ?? '' ) !== $snapshot['identity'] || ( $state['version'] ?? '' ) !== $snapshot['version'] || ( $state['sha256'] ?? '' ) !== $snapshot['sha256'] || ( $state['generation'] ?? '' ) !== $config['generation'] || ( $state['model'] ?? '' ) !== $config['embedding_model'] || ( $state['dimension'] ?? null ) !== $config['dimension'] || ( $state['chunks'] ?? null ) !== $chunks || ! is_array( $state['vectors'] ?? null ) || ! array_is_list( $state['vectors'] ) || ! is_int( $state['cursor'] ?? null ) || $state['cursor'] < 0 || $state['cursor'] > count( $chunks ) || count( $state['vectors'] ) !== $state['cursor'] || ! in_array( $state['status'] ?? '', array( 'pending', 'ready' ), true ) || ( 'ready' === $state['status'] ) !== ( count( $chunks ) === $state['cursor'] ) || ( $ready && 'ready' !== $state['status'] ) ) {
			return VWV_AI::vwv_error( 'index_stale' );
		}
		foreach ( $state['vectors'] as $vector ) {
			if ( is_wp_error( VWV_AI::vwv_vector( $vector, $config['dimension'] ) ) ) {
				return VWV_AI::vwv_error( 'state_corrupt' );
			}
		}
		return true;
	}

	/**
	 * Rebuilds at most one bounded batch and resumes only exact current state.
	 *
	 * @since 1.0.0
	 * @param int   $file Exact file ID.
	 * @param int   $batch One to four chunks.
	 * @param array $context Server Policy proof.
	 * @return array|WP_Error Safe progress or failure; no partial query success.
	 */
	public static function vwv_rebuild( $file, $batch = 4, array $context = array() ) {
		if ( ! is_int( $batch ) || $batch < 1 || $batch > 4 ) {
			return VWV_AI::vwv_error( 'batch' );
		}
		$config   = VWV_AI::vwv_configuration( 51 );
		$snapshot = VWV_AI::vwv_snapshot( $file, $context, true );
		if ( is_wp_error( $config ) || ! $config['embeddings'] || is_wp_error( $snapshot ) ) {
			return is_wp_error( $snapshot ) ? $snapshot : VWV_AI::vwv_error( 'disabled' );
		}
		$previous = self::vwv_read( $file );
		$chunks   = self::vwv_chunks( $snapshot );
		if ( is_wp_error( $previous ) || is_wp_error( $chunks ) ) {
			return is_wp_error( $previous ) ? $previous : $chunks;
		}
		$state = $previous;
		if ( ! $state || true !== self::vwv_validate( $state, $snapshot, $config ) ) {
			$state = array(
				'schema'     => 1,
				'revision'   => 1,
				'identity'   => $snapshot['identity'],
				'version'    => $snapshot['version'],
				'sha256'     => $snapshot['sha256'],
				'generation' => $config['generation'],
				'model'      => $config['embedding_model'],
				'dimension'  => $config['dimension'],
				'created_by' => get_current_user_id(),
				'chunks'     => $chunks,
				'vectors'    => array(),
				'cursor'     => 0,
				'status'     => 'pending',
				'updated'    => time(),
			);
		}
		if ( 'ready' === $state['status'] ) {
			return array(
				'state'     => 'ready',
				'completed' => $state['cursor'],
				'total'     => count( $chunks ),
			);
		}
		$slice  = array_slice( $chunks, $state['cursor'], $batch );
		$result = VWV_AI::vwv_embed( array_column( $slice, 'text' ), array( $snapshot ), array( $file => $context ) );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		$current       = VWV_AI::vwv_configuration( 51 );
		$authorization = VWV_AI::vwv_snapshot( $file, $context, true );
		if ( is_wp_error( $current ) || $current['generation'] !== $config['generation'] || is_wp_error( $authorization ) || $authorization['identity'] !== $snapshot['identity'] || $authorization['user'] !== $snapshot['user'] ) {
			return VWV_AI::vwv_error( 'stale' );
		}
		$state['vectors'] = array_merge( $state['vectors'], $result['vectors'] );
		$state['cursor'] += count( $slice );
		$state['status']  = count( $chunks ) === $state['cursor'] ? 'ready' : 'pending';
		$state['updated'] = time();
		$commit           = self::vwv_commit( $file, $previous, $state );
		return is_wp_error( $commit ) ? $commit : array(
			'state'     => $state['status'],
			'completed' => $state['cursor'],
			'total'     => count( $chunks ),
		);
	}

	/**
	 * Reports safe current progress only after current source authorization.
	 *
	 * @since 1.0.0
	 * @param int   $file Exact file ID.
	 * @param array $context Server Policy proof.
	 * @return array|WP_Error Authorized progress without vectors or private hashes.
	 */
	public static function vwv_status( $file, array $context = array() ) {
		$snapshot = VWV_AI::vwv_snapshot( $file, $context );
		$config   = VWV_AI::vwv_configuration( 51 );
		if ( is_wp_error( $snapshot ) || is_wp_error( $config ) ) {
			return is_wp_error( $snapshot ) ? $snapshot : $config;
		}
		if ( ! $config['embeddings'] ) {
			return array( 'state' => 'disabled' );
		}
		$state = self::vwv_read( $file );
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		if ( ! $state ) {
			return array( 'state' => 'missing' );
		}
		return true === self::vwv_validate( $state, $snapshot, $config ) ? array(
			'state'     => $state['status'],
			'completed' => $state['cursor'],
			'total'     => count( $state['chunks'] ),
		) : array( 'state' => 'stale' );
	}

	/**
	 * Validates an explicit bounded file scope without coercing caller data.
	 *
	 * @since 1.0.0
	 * @param array $ids Explicit file IDs.
	 * @return array|WP_Error Unique positive file IDs.
	 */
	private static function vwv_ids( array $ids ) {
		if ( ! $ids || ! array_is_list( $ids ) || count( $ids ) > 100 ) {
			return VWV_AI::vwv_error( 'scope' );
		}
		foreach ( $ids as $id ) {
			if ( ! is_int( $id ) || $id < 1 ) {
				return VWV_AI::vwv_error( 'scope' );
			}
		}
		return array_values( array_unique( $ids ) );
	}

	/**
	 * Retrieves internal excerpts only after current per-file byte authorization.
	 *
	 * @since 1.0.0
	 * @param string $question Bounded question.
	 * @param array  $ids Explicit scope.
	 * @param int    $limit One to eight results.
	 * @param array  $contexts File-keyed server proofs.
	 * @return array|WP_Error Internal ranked chunks.
	 */
	private static function vwv_retrieve( $question, array $ids, $limit, array $contexts ) {
		$ids    = self::vwv_ids( $ids );
		$config = VWV_AI::vwv_configuration( 51 );
		if ( is_wp_error( $ids ) || is_wp_error( $config ) || ! $config['embeddings'] || ! VWV_AI::vwv_text( $question ) || ! is_int( $limit ) || $limit < 1 || $limit > 8 ) {
			return VWV_AI::vwv_error( 'query' );
		}
		$bindings     = array();
		$indices      = array();
		$cells        = 0;
		$source_bytes = 0;
		$total_chunks = 0;
		foreach ( $ids as $file ) {
			if ( isset( $contexts[ $file ] ) && ! is_array( $contexts[ $file ] ) ) {
				return VWV_AI::vwv_error( 'context' );
			}
			$snapshot = VWV_AI::vwv_snapshot( $file, $contexts[ $file ] ?? array() );
			if ( is_wp_error( $snapshot ) ) {
				continue;
			}
			$state = self::vwv_read( $file );
			if ( is_wp_error( $state ) ) {
				return $state;
			}
			if ( $state && true === self::vwv_validate( $state, $snapshot, $config, true ) ) {
				$total_chunks += count( $state['chunks'] );
				$cells        += count( $state['vectors'] ) * $config['dimension'];
				$source_bytes += array_sum( array_map( 'strlen', $snapshot['pages'] ) );
				if ( $total_chunks > 128 || $cells > 262144 || $source_bytes > 4194304 ) {
					return VWV_AI::vwv_error( 'candidate_limit' );
				}
				$bindings[ $file ] = $snapshot;
				$indices[ $file ]  = $state;
			}
		}
		if ( ! $bindings ) {
			return array();
		}
		$embedded = VWV_AI::vwv_embed( array( $question ), array_values( $bindings ), $contexts, false );
		if ( is_wp_error( $embedded ) ) {
			return $embedded;
		}
		$ranked = array();
		foreach ( $indices as $file => $state ) {
			foreach ( $state['vectors'] as $position => $vector ) {
				$unit  = VWV_AI::vwv_vector( $vector, $config['dimension'] );
				$score = 0.0;
				foreach ( $unit as $dimension => $value ) {
					$score += $value * $embedded['vectors'][0][ $dimension ];
				}
				$chunk            = $state['chunks'][ $position ];
				$chunk['score']   = max( -1.0, min( 1.0, $score ) );
				$chunk['title']   = $bindings[ $file ]['title'];
				$chunk['version'] = $bindings[ $file ]['version'];
				$chunk['page']    = 'pdf_page' === $bindings[ $file ]['location_kind'] ? $chunk['part'] : 0;
				$ranked[]         = $chunk;
			}
		}
		usort(
			$ranked,
			static function ( $left, $right ) {
				$order = $right['score'] <=> $left['score'];
				return 0 !== $order ? $order : strcmp( $left['id'], $right['id'] );
			}
		);
		$ranked = array_slice( $ranked, 0, $limit );
		foreach ( $bindings as $file => $binding ) {
			$current = self::vwv_read( $file );
			if ( true !== VWV_AI::vwv_recheck( $binding, $contexts[ $file ] ?? array() ) || is_wp_error( $current ) || $current !== $indices[ $file ] ) {
				return VWV_AI::vwv_error( 'stale' );
			}
		}
		$current = VWV_AI::vwv_configuration( 51 );
		return ! is_wp_error( $current ) && $current['generation'] === $config['generation'] ? $ranked : VWV_AI::vwv_error( 'stale' );
	}

	/**
	 * Returns safe semantic hits, never stored vectors, hashes or private paths.
	 *
	 * @since 1.0.0
	 * @param string $question Bounded question.
	 * @param array  $ids Explicit file scope.
	 * @param int    $limit One to eight hits.
	 * @param array  $contexts File-keyed server proofs.
	 * @return array|WP_Error Current access-filtered hits.
	 */
	public static function vwv_query( $question, array $ids, $limit = 8, array $contexts = array() ) {
		$chunks = self::vwv_retrieve( $question, $ids, $limit, $contexts );
		if ( is_wp_error( $chunks ) ) {
			return $chunks;
		}
		$result = array();
		foreach ( $chunks as $chunk ) {
			$result[] = array(
				'file'    => $chunk['file'],
				'version' => $chunk['version'],
				'title'   => $chunk['title'],
				'part'    => $chunk['part'],
				'page'    => $chunk['page'],
				'snippet' => mb_substr( sanitize_textarea_field( $chunk['text'] ), 0, 320, 'UTF-8' ),
				'score'   => $chunk['score'],
			);
		}
		return $result;
	}

	/**
	 * Retrieves local evidence and requests a citation-checked answer.
	 *
	 * @since 1.0.0
	 * @param int    $provider Approved answer provider.
	 * @param string $question Bounded question.
	 * @param array  $ids Explicit file scope.
	 * @param array  $contexts File-keyed server proofs.
	 * @return array|WP_Error Current answer or explicit insufficient evidence.
	 */
	public static function vwv_answer( $provider, $question, array $ids, array $contexts = array() ) {
		$config = VWV_AI::vwv_configuration( $provider );
		if ( is_wp_error( $config ) || ! $config['answers'] || ! in_array( $provider, array( 51, 52 ), true ) ) {
			return VWV_AI::vwv_error( 'disabled' );
		}
		$chunks = self::vwv_retrieve( $question, $ids, 8, $contexts );
		return is_wp_error( $chunks ) ? $chunks : VWV_AI::vwv_cited_answer( $provider, $question, $chunks, $contexts );
	}

	/**
	 * Reads the current user's bounded live definitions.
	 *
	 * @since 1.0.0
	 * @param int|null $user Optional. Trusted subject, or null for the current user.
	 * @return array|WP_Error Private definitions; never another user's data.
	 */
	private static function vwv_collection_state( $user = null ) {
		$user = null === $user ? get_current_user_id() : $user;
		if ( ! is_int( $user ) || $user < 1 ) {
			return VWV_AI::vwv_error( 'permission' );
		}
		$state = self::vwv_read( $user, 'user' );
		if ( is_wp_error( $state ) || ( $state && ( ( $state['owner'] ?? null ) !== $user || ! is_array( $state['items'] ?? null ) || count( $state['items'] ) > 20 ) ) ) {
			return VWV_AI::vwv_error( 'state_corrupt' );
		}
		foreach ( $state['items'] ?? array() as $key => $item ) {
			if ( ! is_string( $key ) || ! preg_match( '/^[a-f0-9]{32}$/D', $key ) || ! is_array( $item ) || ! VWV_AI::vwv_text( $item['name'] ?? null, 160 ) || sanitize_text_field( $item['name'] ) !== $item['name'] || ! VWV_AI::vwv_text( $item['question'] ?? null ) || ! is_array( $item['ids'] ?? null ) || is_wp_error( self::vwv_ids( $item['ids'] ) ) || ( ! is_int( $item['threshold'] ?? null ) && ! is_float( $item['threshold'] ?? null ) ) || ! is_finite( (float) $item['threshold'] ) || $item['threshold'] < -1 || $item['threshold'] > 1 ) {
				return VWV_AI::vwv_error( 'state_corrupt' );
			}
		}
		return $state;
	}

	/**
	 * Saves only the current user's explicit, currently authorized live scope.
	 *
	 * @since 1.0.0
	 * @param string $key Existing opaque key, or empty for a new definition.
	 * @param string $name Plain customer label.
	 * @param string $question Bounded saved query.
	 * @param array  $ids Explicit positive file scope.
	 * @param float  $threshold Minimum cosine score, between minus one and one.
	 * @param array  $contexts File-keyed server proofs.
	 * @return string|WP_Error Saved opaque key or failure.
	 */
	public static function vwv_collection_save( $key, $name, $question, array $ids, $threshold = 0.0, array $contexts = array() ) {
		return VWV_Reports::vwv_collection_write(
			get_current_user_id(),
			static function () use ( $key, $name, $question, $ids, $threshold, $contexts ) {
				return self::vwv_collection_save_owned( $key, $name, $question, $ids, $threshold, $contexts );
			}
		);
	}

	/**
	 * Persists a definition only inside the current user's shared write claim.
	 *
	 * @since 1.0.0
	 * @param string $key Existing opaque key, or empty for a new definition.
	 * @param string $name Plain customer label.
	 * @param string $question Bounded saved query.
	 * @param array  $ids Explicit positive file scope.
	 * @param float  $threshold Minimum cosine score.
	 * @param array  $contexts File-keyed server proofs.
	 * @return string|WP_Error Saved key or explicit failure.
	 */
	private static function vwv_collection_save_owned( $key, $name, $question, array $ids, $threshold, array $contexts ) {
		$state = self::vwv_collection_state();
		$ids   = self::vwv_ids( $ids );
		if ( is_wp_error( $state ) || is_wp_error( $ids ) || ! is_string( $key ) || ( '' !== $key && ! isset( $state['items'][ $key ] ) ) || ! VWV_AI::vwv_text( $name, 160 ) || sanitize_text_field( $name ) !== $name || ! VWV_AI::vwv_text( $question ) || ( ! is_int( $threshold ) && ! is_float( $threshold ) ) || ! is_finite( (float) $threshold ) || $threshold < -1 || $threshold > 1 ) {
			return VWV_AI::vwv_error( 'collection' );
		}
		$next = $state ? $state : array(
			'schema'   => 1,
			'revision' => 1,
			'owner'    => get_current_user_id(),
			'items'    => array(),
		);
		if ( '' === $key ) {
			if ( count( $next['items'] ) >= 20 ) {
				return VWV_AI::vwv_error( 'collection_limit' );
			}
			$key = str_replace( '-', '', wp_generate_uuid4() );
		}
		foreach ( $ids as $file ) {
			if ( ( isset( $contexts[ $file ] ) && ! is_array( $contexts[ $file ] ) ) || is_wp_error( VWV_AI::vwv_snapshot( $file, $contexts[ $file ] ?? array() ) ) ) {
				return VWV_AI::vwv_error( 'permission' );
			}
		}
		$next['items'][ $key ] = array(
			'name'      => $name,
			'question'  => $question,
			'ids'       => $ids,
			'threshold' => (float) $threshold,
		);
		$commit                = self::vwv_commit( get_current_user_id(), $state, $next, 'user' );
		return is_wp_error( $commit ) ? $commit : $key;
	}

	/**
	 * Lists safe own definitions without exposing revoked source IDs.
	 *
	 * @since 1.0.0
	 * @return array|WP_Error Own names, queries and current visible scope only.
	 */
	public static function vwv_collections() {
		$state = self::vwv_collection_state();
		if ( is_wp_error( $state ) ) {
			return $state;
		}
		$files = array();
		foreach ( $state['items'] ?? array() as $item ) {
			$files = array_merge( $files, $item['ids'] );
		}
		$prepared = is_callable( array( 'VWV_Commerce_Runtime', 'vwv_prepare_consumer' ) ) ? VWV_Commerce_Runtime::vwv_prepare_consumer( array_values( array_unique( $files, SORT_REGULAR ) ) ) : new WP_Error( 'vwv_purchase_unavailable', __( 'Current paid access preparation is unavailable.', 'vaultweave' ) );
		if ( is_wp_error( $prepared ) ) {
			return $prepared;
		}
		$result = array();
		foreach ( $state['items'] ?? array() as $key => $item ) {
			$item['ids']    = array_values(
				array_filter(
					$item['ids'],
					static function ( $file ) {
						return VWV_Policy::vwv_visible( $file, get_current_user_id() );
					}
				)
			);
			$result[ $key ] = $item;
		}
		return $result;
	}

	/**
	 * Deletes only the current user's named query, never files or vectors.
	 *
	 * @since 1.0.0
	 * @param string $key Exact own definition key.
	 * @return true|WP_Error Verified deletion or failure.
	 */
	public static function vwv_collection_delete( $key ) {
		return VWV_Reports::vwv_collection_write(
			get_current_user_id(),
			static function () use ( $key ) {
				return self::vwv_collection_delete_owned( $key );
			}
		);
	}

	/**
	 * Removes one definition while the current user owns the shared write claim.
	 *
	 * @since 1.0.0
	 * @param string $key Exact own definition key.
	 * @return true|WP_Error Verified mutation or failure.
	 */
	private static function vwv_collection_delete_owned( $key ) {
		$state = self::vwv_collection_state();
		if ( is_wp_error( $state ) || ! is_string( $key ) || ! isset( $state['items'][ $key ] ) ) {
			return VWV_AI::vwv_error( 'collection' );
		}
		$next = $state;
		unset( $next['items'][ $key ] );
		return self::vwv_commit( get_current_user_id(), $state, $next, 'user' );
	}

	/**
	 * Reads an exact subject only inside the current owned native privacy call.
	 *
	 * @since 1.0.0
	 * @param int $subject Verified privacy subject ID.
	 * @return array|WP_Error Unique complete state, or explicit failure.
	 */
	public static function vwv_privacy_collections( int $subject ) {
		$allowed = VWV_Reports::vwv_privacy_subject( $subject );
		return is_wp_error( $allowed ) ? $allowed : self::vwv_collection_state( $subject );
	}

	/**
	 * Replaces an exact prior definition set with an empty nonpersonal tombstone.
	 *
	 * No delete-by-selected-ID race or empty previous-value CAS is permitted.
	 * Uncoordinated third-party writes are outside the shared-lease guarantee.
	 *
	 * @since 1.0.0
	 * @param int   $subject Verified privacy subject ID.
	 * @param array $expected Complete validated snapshot read under the same claim.
	 * @return bool|WP_Error Whether personal definitions were removed, or conflict.
	 */
	public static function vwv_privacy_clear_collections( int $subject, array $expected ) {
		$allowed = VWV_Reports::vwv_privacy_subject( $subject, 'erase' );
		if ( is_wp_error( $allowed ) ) {
			return $allowed;
		}
		$current = self::vwv_collection_state( $subject );
		if ( is_wp_error( $current ) || $current !== $expected ) {
			return VWV_AI::vwv_error( 'conflict' );
		}
		if ( ! $current || ! $current['items'] ) {
			return false;
		}
		$next          = $current;
		$next['items'] = array();
		$changed       = self::vwv_commit( $subject, $current, $next, 'user' );
		return is_wp_error( $changed ) ? $changed : true;
	}

	/**
	 * Evaluates a saved definition against current access and current indices.
	 *
	 * @since 1.0.0
	 * @param string $key Exact own definition key.
	 * @param array  $contexts File-keyed server proofs.
	 * @return array|WP_Error Fresh thresholded hits, never cached answers.
	 */
	public static function vwv_collection_run( $key, array $contexts = array() ) {
		$state = self::vwv_collection_state();
		if ( is_wp_error( $state ) || ! is_string( $key ) || ! isset( $state['items'][ $key ] ) ) {
			return VWV_AI::vwv_error( 'collection' );
		}
		$item   = $state['items'][ $key ];
		$result = self::vwv_query( $item['question'], $item['ids'], 8, $contexts );
		return is_wp_error( $result ) ? $result : array_values(
			array_filter(
				$result,
				static function ( $hit ) use ( $item ) {
					return $hit['score'] >= $item['threshold'];
				}
			)
		);
	}
}
