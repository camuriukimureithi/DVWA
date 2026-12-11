<?php

if( isset( $_REQUEST[ 'Submit' ] ) ) {
	$raw_id = $_REQUEST[ 'id' ] ?? null;
	$id = false;
	if( is_scalar( $raw_id ) && preg_match( '/\A[0-9]+\z/', (string)$raw_id ) ) {
		$normalized_id = ltrim( (string)$raw_id, '0' );
		$id = filter_var( $normalized_id === '' ? '0' : $normalized_id, FILTER_VALIDATE_INT, array( 'options' => array( 'min_range' => 0 ) ) );
	}

	if( $id !== false ) {
		switch( $_DVWA[ 'SQLI_DB' ] ) {
			case MYSQL:
				try {
					$data = $db->prepare( 'SELECT first_name, last_name FROM users WHERE user_id = :id LIMIT 1;' );
					if( $data === false || !$data->bindValue( ':id', $id, PDO::PARAM_INT ) || !$data->execute() ) {
						error_log( 'SQLi low-level MySQL query failed.' );
						$html .= '<pre>An internal error occurred.</pre>';
						break;
					}

					while( $row = $data->fetch( PDO::FETCH_ASSOC ) ) {
						$id_html = htmlspecialchars( (string)$id, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
						$first = htmlspecialchars( (string)$row[ 'first_name' ], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
						$last = htmlspecialchars( (string)$row[ 'last_name' ], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
						$html .= "<pre>ID: {$id_html}<br />First name: {$first}<br />Surname: {$last}</pre>";
					}
				} catch( PDOException $e ) {
					error_log( 'SQLi low-level MySQL query failed: ' . $e->getMessage() );
					$html .= '<pre>An internal error occurred.</pre>';
				}
				break;
			case SQLITE:
				global $sqlite_db_connection;

				try {
					$stmt = $sqlite_db_connection->prepare( 'SELECT first_name, last_name FROM users WHERE user_id = :id LIMIT 1;' );
					if( $stmt === false || !$stmt->bindValue( ':id', $id, SQLITE3_INTEGER ) ) {
						error_log( 'SQLi low-level SQLite query failed: ' . $sqlite_db_connection->lastErrorMsg() );
						$html .= '<pre>An internal error occurred.</pre>';
						break;
					}

					$results = $stmt->execute();
					$stmt->close();
					if( $results === false ) {
						error_log( 'SQLi low-level SQLite query failed: ' . $sqlite_db_connection->lastErrorMsg() );
						$html .= '<pre>An internal error occurred.</pre>';
						break;
					}

					while( $row = $results->fetchArray( SQLITE3_ASSOC ) ) {
						$id_html = htmlspecialchars( (string)$id, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
						$first = htmlspecialchars( (string)$row[ 'first_name' ], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
						$last = htmlspecialchars( (string)$row[ 'last_name' ], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
						$html .= "<pre>ID: {$id_html}<br />First name: {$first}<br />Surname: {$last}</pre>";
					}
					$results->finalize();
				} catch( Exception $e ) {
					error_log( 'SQLi low-level SQLite query failed: ' . $e->getMessage() );
					$html .= '<pre>An internal error occurred.</pre>';
				}
				break;
		}
	}
}

?>
