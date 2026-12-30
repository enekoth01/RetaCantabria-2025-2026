<?php
require_once "constantes.php";



/**
 * --------------------------------------------------
 * FUNCIÓN: ejecutar
 * --------------------------------------------------
 * Ejecuta una consulta preparada. Los datos viajan
 * separados del SQL, lo que evita inyecciones SQL.
 */
function ejecutar($conexion, $sql, $parametros = [])
{
    $stmt = $conexion->prepare($sql);
    $stmt->execute($parametros);
    return $stmt;
}

/**
 * --------------------------------------------------
 * FUNCIÓN: getConexion
 * --------------------------------------------------
 * Crea y devuelve una conexión PDO a la base de datos
 * "academia".
 * - Usa UTF-8
 * - Activa excepciones para errores PDO
 * Devuelve:
 *  - Objeto PDO si la conexión es correcta
 *  - false si ocurre un error
 */
function getConexion()
{
    // Nombre de la base de datos
    $basedatos = 'academia';
    
    try {
        // Cadena de conexión PDO con MySQL
        $conexion = new PDO("mysql:host=" . HOST . ";dbname=$basedatos;charset=utf8", USERNAME, PASSWORD);
        // Configura PDO para lanzar excepciones en errores
        $conexion->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        // Usa sentencias preparadas reales de MySQL, no emuladas por PDO
        $conexion->setAttribute(PDO::ATTR_EMULATE_PREPARES, false);
        $conexion->exec("SET block_encryption_mode = 'aes-256-ecb'");

        // La clave AES llega del entorno y queda en una variable de esta conexión.
        // Las consultas la usan como @clave_aes, sin escribirla en el código.
        if (AES_KEY === "") {
            throw new RuntimeException("Falta la variable de entorno DB_AES_KEY");
        }
        ejecutar($conexion, "SET @clave_aes = ?", [AES_KEY]);
        
        return $conexion;
    } catch (PDOException $e) {
        // Muestra error de conexión
        echo "Error al conectar: " . $e->getMessage();
        return false;
    }
}

/**
 * --------------------------------------------------
 * FUNCIÓN: getConexion_sinBD
 * --------------------------------------------------
 * Conecta al servidor MySQL sin seleccionar una base
 * de datos concreta.
 * Se usa para crear bases de datos.
 */
function getConexion_sinBD()
{
    try {
        // Crea un objeto PDO para conectarse a MySQL en localhost
        // No se especifica base de datos (útil para crear BBDD)
        $conexion = new PDO("mysql:host=" . HOST . ";charset=utf8", USERNAME, PASSWORD);
        
        // Configura PDO para lanzar excepciones en caso de error
        $conexion->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        
        // Devuelve la conexión establecida correctamente
        return $conexion;
    } catch (PDOException $e) {

        // Muestra el error de conexión si falla
        echo "Error al conectar: " . $e->getMessage();

        // Devuelve false indicando que no se pudo conectar
        return false;
    }
}


/**
 * --------------------------------------------------
 * FUNCIÓN: usuarioCorrecto
 * --------------------------------------------------
 * Verifica si un usuario existe con:
 * - nombre o email (cifrados con AES)
 * - contraseña (hash de password_hash)
 * - rol específico
 * Devuelve true si existe coincidencia.
 */
function usuarioCorrecto($usuario, $password, $rol)
{
    $conexion = getConexion();
    if (!$conexion) return false;

    // Solo procesa si la petición es POST
    if ($_SERVER["REQUEST_METHOD"] == "POST") {
   

    // Busca los usuarios con ese nombre o email y ese rol
    $sql = "SELECT contrasena
        FROM usuarios
        WHERE (
            CAST(AES_DECRYPT(nombre, @clave_aes) AS CHAR) = ?
            OR CAST(AES_DECRYPT(email, @clave_aes) AS CHAR) = ?
        )
        AND rol = ?";

    $stmt = ejecutar($conexion, $sql, [$usuario, $usuario, $rol]);

    // Compara la contraseña con el hash guardado
    foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $hash) {
        if (password_verify($password, $hash)) return true;
    }
    return false;
}
return false;
}


/**
 * --------------------------------------------------
 * FUNCIÓN: registrarUsuario
 * --------------------------------------------------
 * Inserta un nuevo usuario en la tabla usuarios:
 * - nombre y email cifrados con AES
 * - contraseña con password_hash
 * - rol asignado
 */
function registrarUsuario($nombre, $password, $email, $rol)
{
    
    //Obtiene la conexión a la base de datos
    $conexion = getConexion();

    // Si la conexión falla, devuelve false
    if (!$conexion) return false;


    // Solo ejecuta la inserción si la petición HTTP es POST
    if ($_SERVER["REQUEST_METHOD"] == "POST") {

        $hash = password_hash($password, PASSWORD_DEFAULT);

        // Construye la consulta SQL para insertar un nuevo usuario
        $sql = " INSERT INTO usuarios (nombre, email, rol, contrasena)
            VALUES (
                AES_ENCRYPT(?, @clave_aes),    -- Cifra el nombre con AES
                AES_ENCRYPT(?, @clave_aes),     -- Cifra el email con AES
                ?,                                 -- Asigna el rol
                ?                                 -- Hash generado con password_hash
            )
        ";
        
        // Ejecuta la consulta
        if (ejecutar($conexion, $sql, [$nombre, $email, $rol, $hash])) {
            echo "Usuario registrado correctamente";
            // Devuelve el nombre del usuario registrado
            return $nombre;
        } else {
            // Mensaje de error si falla la inserción    
            echo "Error al registrar usuario";
        }
    }
}


/**
 * --------------------------------------------------
 * FUNCIÓN: exigirSesion
 * --------------------------------------------------
 * Corta la petición si no hay sesión iniciada o si el
 * rol no está entre los permitidos. Se llama al principio
 * de cada página, antes de procesar ningún formulario.
 * Sin argumentos vale cualquier rol con sesión.
 */
function exigirSesion(...$roles)
{
    if (empty($_SESSION["usuario"]) || empty($_SESSION["rol"])) {
        header("Location: login.php");
        exit;
    }
    if ($roles && !in_array($_SESSION["rol"], $roles, true)) {
        http_response_code(403);
        exit("No tienes permiso para acceder a esta página.");
    }
}


/**
 * --------------------------------------------------
 * FUNCIÓN: menuporrol
 * --------------------------------------------------
 * Devuelve el archivo de menú según el rol del usuario.
 */
function menuporrol($rol){
    switch ($rol) {
        case 'administrador': return 'menu_admin.php';
        case 'alumno': return 'menu_alum.php';
        case 'maestro': return 'menu_prof.php';
        case 'visitante': return 'menu_visi.php';
    }
}



/**
 * --------------------------------------------------
 * FUNCIÓN: datosmisclases
 * --------------------------------------------------
 * Devuelve las clases, grupos, profesor y horario en las que está inscrito un alumno.
 * Maneja profesores eliminados y LEFT JOINs.
 */
function datosmisclases($usuario){
    $conexion = getConexion();
    if (!$conexion) return false;


    $sql = "SELECT DISTINCT
                c.nombre AS clase,
                g.nombre AS grupo,
                IFNULL(CAST(AES_DECRYPT(p.nombre, @clave_aes) AS CHAR), 'Usuario eliminado') AS profesor,
                c.horario
            FROM usuarios u
            LEFT JOIN grupo_usuarios gu ON gu.usuario_id = u.id_usuario
            LEFT JOIN grupos g ON g.id_grupo = gu.grupo_id
            LEFT JOIN clases c ON c.id_clase = g.clase_id
            LEFT JOIN usuarios p ON p.id_usuario = c.usuario_profesor
            WHERE CAST(AES_DECRYPT(u.nombre, @clave_aes) AS CHAR) = ?";

    $stmt = ejecutar($conexion, $sql, [$usuario]);

    return $stmt->fetchAll(PDO::FETCH_OBJ);
}

/**
 * --------------------------------------------------
 * FUNCIÓN: datosmisclases_prof
 * --------------------------------------------------
 * Devuelve las clases impartidas por un profesor.
 * Maneja LEFT JOIN seguro y usuarios eliminados.
 */
function datosmisclases_prof($usuario){
    $conexion = getConexion();
    if (!$conexion) return false;


    $sql = "SELECT 
                c.id_clase, 
                c.nombre AS clase,
                c.horario
            FROM usuarios u
            LEFT JOIN clases c ON c.usuario_profesor = u.id_usuario
            WHERE CAST(AES_DECRYPT(u.nombre, @clave_aes) AS CHAR) = ?";

    $stmt = ejecutar($conexion, $sql, [$usuario]);

    return $stmt->fetchAll(PDO::FETCH_OBJ);
}
/**
 * --------------------------------------------------
 * FUNCIÓN: datostareas
 * --------------------------------------------------
 * Devuelve las tareas y notas de un alumno en una clase.
 * Usa LEFT JOIN y IFNULL para manejar usuarios eliminados.
 */
function datostareas($usuario, $clase){
    $conexion = getConexion();
    if (!$conexion) return false;


    $sql = "SELECT 
                t.tarea AS titulo,
                t.fecha_entrega,
                t.nota,
                IFNULL(CAST(AES_DECRYPT(u.nombre, @clave_aes) AS CHAR), 'Usuario eliminado') AS alumno
            FROM tarea t
            LEFT JOIN usuarios u ON u.id_usuario = t.usuario_id
            LEFT JOIN clases c ON c.id_clase = t.clase_id
            WHERE CAST(AES_DECRYPT(u.nombre, @clave_aes) AS CHAR) = ?
              AND c.nombre = ?";

    $stmt = ejecutar($conexion, $sql, [$usuario, $clase]);

    return $stmt->fetchAll(PDO::FETCH_OBJ);
}

function datostareasprof($clase){
    $conexion = getConexion();
    if (!$conexion) return false;


    $sql = "SELECT 
                t.tarea AS titulo,
                t.fecha_entrega,
                CAST(AES_DECRYPT(u.nombre, @clave_aes) AS CHAR) AS alumno
            FROM tarea t
            LEFT JOIN usuarios u ON u.id_usuario = t.usuario_id
            LEFT JOIN clases c ON c.id_clase = t.clase_id
            WHERE c.nombre = ?";

    $stmt = ejecutar($conexion, $sql, [$clase]);

    return $stmt->fetchAll(PDO::FETCH_OBJ);
}

/**
 * --------------------------------------------------
 * FUNCIÓN: datosperfil
 * --------------------------------------------------
 * Devuelve los datos del perfil del usuario.
 */
function datosperfil($usuario){
    $conexion = getConexion();
    if (!$conexion) return false;

    $sql = "
        SELECT 
            id_usuario AS id_usuario, 
            CAST(AES_DECRYPT(nombre, @clave_aes) AS CHAR) AS nombre,
            CAST(AES_DECRYPT(email, @clave_aes) AS CHAR) AS email,
            fecha_registro
        FROM usuarios
        WHERE 
            CAST(AES_DECRYPT(nombre, @clave_aes) AS CHAR) = ?
            OR CAST(AES_DECRYPT(email, @clave_aes) AS CHAR) = ?
    ";

    $stmt = ejecutar($conexion, $sql, [$usuario, $usuario]);
    return $stmt->fetchAll(PDO::FETCH_OBJ);
}



/**
 * --------------------------------------------------
 * FUNCIÓN: modificarUsuario
 * --------------------------------------------------
 * Modifica los datos de un usuario existente.
 * - Cifra nombre y email con AES
 * - Hashea la contraseña con password_hash
 * - Usa el ID del usuario (clave primaria)
 */
function modificarUsuario($id_usuario, $nombre, $email, $password)
{
    $conexion = getConexion();
    if (!$conexion) return false;


    if ($_SERVER["REQUEST_METHOD"] == "POST") {

        $hash = password_hash($password, PASSWORD_DEFAULT);

        $sql = "UPDATE usuarios SET 
                    nombre = AES_ENCRYPT(?, @clave_aes),
                    email = AES_ENCRYPT(?, @clave_aes),
                    contrasena = ?
                WHERE id_usuario = ?";

        if (ejecutar($conexion, $sql, [$nombre, $email, $hash, $id_usuario])) {
            echo "Usuario editado correctamente";
            return true;
        }

        echo "Error al editar usuario";
        return false;
    }
}


function borrarusuario($id_usuario){
    
    // Obtiene la conexión a la base de datos
    $conexion = getConexion();
    
    // Si la conexión falla, devuelve false
    if (!$conexion) return false;
    
    // Construye la consulta SQL para eliminar el usuario
    // Se filtra por el ID del usuario
        $sql = "DELETE FROM usuarios WHERE id_usuario = ?";

        // Ejecuta la consulta DELETE
        if (ejecutar($conexion, $sql, [$id_usuario])) {

            // Mensaje de éxito si el borrado fue correcto
            echo "Usuario borrado correctamente";
            return true;
        } else {
            // Mensaje de error si la consulta falla
            echo "Error al borrar usuario";
        }
    }



/**
 * --------------------------------------------------
 * FUNCIÓN: datosmateriales
 * --------------------------------------------------
 * Obtiene los materiales asociados a una clase concreta.
 * Devuelve:
 * - nombre del material
 * - descripción
 * - cantidad asignada a la clase
 */
function datosmateriales($clase){

    // Obtiene conexión a la base de datos
    $conexion = getConexion();
    if (!$conexion) return false;

    // Consulta que une materiales con la tabla intermedia
    // clase_materiales y la tabla clases
    $sql = "SELECT 
                materiales.nombre,
                materiales.descripcion,
                clase_materiales.cantidad
            FROM materiales
            JOIN clase_materiales ON clase_materiales.material_id = materiales.id_material
            JOIN clases ON clases.id_clase = clase_materiales.clase_id
            WHERE clases.nombre = ?";

    // Ejecuta la consulta
    $stmt = ejecutar($conexion, $sql, [$clase]);

    // Devuelve todos los resultados como objetos
    return $stmt->fetchAll(PDO::FETCH_OBJ);
}


/**
 * --------------------------------------------------
 * FUNCIÓN: agregarMaterial
 * --------------------------------------------------
 * Inserta un nuevo material y lo asocia a una clase
 * con una cantidad determinada.
 */
function agregarMaterial($clase, $nombre, $descripcion, $cantidad)
{
    $conexion = getConexion();
    if (!$conexion) return false;

    // Solo ejecuta la lógica si la petición es POST
    if ($_SERVER["REQUEST_METHOD"] == "POST") {

        // Inserta el material en la tabla materiales
        $sql = "INSERT INTO materiales (nombre, descripcion) 
                   VALUES (?, ?)";

        if (ejecutar($conexion, $sql, [$nombre, $descripcion])) {

            // Obtiene el ID del material recién insertado
            $material_id = $conexion->lastInsertId();

            // Asocia el material a la clase indicada
            $sqlclasematerial = "INSERT INTO clase_materiales (clase_id, material_id, cantidad) 
                                 VALUES ((SELECT id_clase FROM clases WHERE nombre = ?),
                                          ?, 
                                          ?)";

            if (ejecutar($conexion, $sqlclasematerial, [$clase, $material_id, $cantidad])) {
                echo "Material agregado correctamente";
                return true;
            } else {
                echo "Error al asociar material a la clase";
            }
        } else {
            echo "Error al agregar material";
        }
    }
}



/**
 * --------------------------------------------------
 * FUNCIÓN: datosgrupo
 * --------------------------------------------------
 * Obtiene los grupos de una clase y los alumnos asociados.
 * Maneja usuarios eliminados y LEFT JOINs seguros.
 */
function datosgrupo($usuario, $clase){
    $conexion = getConexion();
    if (!$conexion) return false;


    $sql = "SELECT DISTINCT
                c.nombre AS clase,
                g.id_grupo,
                g.nombre AS grupo,
                IFNULL(CAST(AES_DECRYPT(ua.nombre, @clave_aes) AS CHAR), 'Usuario eliminado') AS alumno
            FROM clases c
            JOIN usuarios up ON up.id_usuario = c.usuario_profesor
            JOIN grupos g ON g.clase_id = c.id_clase
            LEFT JOIN grupo_usuarios gu ON gu.grupo_id = g.id_grupo
            LEFT JOIN usuarios ua ON ua.id_usuario = gu.usuario_id
            WHERE c.usuario_profesor IN (
                SELECT id_usuario 
                FROM usuarios 
                WHERE CAST(AES_DECRYPT(nombre, @clave_aes) AS CHAR) = ?
            )
            OR c.nombre = ?
            ORDER BY g.nombre";

    $stmt = ejecutar($conexion, $sql, [$usuario, $clase]);

    return $stmt->fetchAll(PDO::FETCH_OBJ);
}


/**
 * --------------------------------------------------
 * FUNCIÓN: agregaralumnogrupo
 * --------------------------------------------------
 * Asocia un alumno existente a un grupo.
 * No falla si el alumno fue eliminado.
 */
function agregaralumnogrupo($nombre, $alumno){
    $conexion = getConexion();
    if (!$conexion) return false;


    if ($_SERVER["REQUEST_METHOD"] == "POST") {

        $sql = "INSERT INTO grupo_usuarios (grupo_id, usuario_id)
                SELECT 
                    g.id_grupo,
                    u.id_usuario
                FROM grupos g
                JOIN usuarios u ON u.id_usuario = (
                    SELECT id_usuario 
                    FROM usuarios 
                    WHERE CAST(AES_DECRYPT(nombre, @clave_aes) AS CHAR) = ?
                    LIMIT 1
                )
                WHERE g.nombre = ?";

        if (ejecutar($conexion, $sql, [$alumno, $nombre])) {
            echo "Alumno agregado correctamente al grupo";
            return true;
        }

        echo "Error al agregar alumno al grupo";
        return false;
    }
}


/**
 * --------------------------------------------------
 * FUNCIÓN: getnotificaciones
 * --------------------------------------------------
 * Obtiene todas las notificaciones de un usuario
 * desencriptando el nombre con AES.
 */
function getnotificaciones($usuario){
    $conexion = getConexion();
    if (!$conexion) return false;


    // Obtenemos el ID del usuario según nombre
    $sql = "SELECT 
                n.id, 
                n.fecha, 
                n.mensaje, 
                n.leida,
                IFNULL(CAST(AES_DECRYPT(u.nombre, @clave_aes) AS CHAR), 'Usuario eliminado') AS usuario
            FROM notificaciones n
            LEFT JOIN usuarios u ON u.id_usuario = n.usuario_id
            WHERE n.usuario_id = (
                SELECT id_usuario
                FROM usuarios
                WHERE CAST(AES_DECRYPT(nombre, @clave_aes) AS CHAR) = ?
                LIMIT 1
            )";

    $stmt = ejecutar($conexion, $sql, [$usuario]);

    return $stmt->fetchAll(PDO::FETCH_OBJ);
}

/**
 * --------------------------------------------------
 * FUNCIÓN: getnotificacionesnol
 * --------------------------------------------------
 * Obtiene todas las notificaciones no leídas de un usuario
 */
function getnotificacionesnol($usuario){
    $conexion = getConexion();
    if (!$conexion) return false;


    $sql = "SELECT 
                n.id, 
                n.fecha, 
                n.mensaje, 
                n.leida,
                IFNULL(CAST(AES_DECRYPT(u.nombre, @clave_aes) AS CHAR), 'Usuario eliminado') AS usuario
            FROM notificaciones n
            LEFT JOIN usuarios u ON u.id_usuario = n.usuario_id
            WHERE n.usuario_id = (
                SELECT id_usuario
                FROM usuarios
                WHERE CAST(AES_DECRYPT(nombre, @clave_aes) AS CHAR) = ?
                LIMIT 1
            )
            AND n.leida = 0";

    $stmt = ejecutar($conexion, $sql, [$usuario]);

    return $stmt->fetchAll(PDO::FETCH_OBJ);
}

/**
 * --------------------------------------------------
 * FUNCIÓN: marcarleida
 * --------------------------------------------------
 * Marca una notificación como leída.
 */
function marcarleida($id){
    $conexion = getConexion();
    if (!$conexion) return false;

    $sql = "UPDATE notificaciones SET leida = 1 WHERE id = ?";

    return ejecutar($conexion, $sql, [$id]);
}

/**
 * --------------------------------------------------
 * FUNCIÓN: crearnotificacion
 * --------------------------------------------------
 * Crea una notificación para un usuario concreto.
 */
function crearnotificacion($nombre, $mensaje) {
    $conexion = getConexion();
    if (!$conexion) return false;


    // Inserta notificación solo si el usuario existe
    $sql = "INSERT INTO notificaciones (usuario_id, mensaje) 
            VALUES (
                (SELECT id_usuario
                 FROM usuarios
                 WHERE CAST(AES_DECRYPT(nombre, @clave_aes) AS CHAR) = ?
                 LIMIT 1),
                ?
            )";

    return (bool) ejecutar($conexion, $sql, [$nombre, $mensaje]);
}

/**
 * --------------------------------------------------
 * FUNCIÓN: agregartarea
 * --------------------------------------------------
 * Inserta una tarea para un alumno existente.
 * No falla si el alumno fue eliminado.
 */
function agregartarea($clase, $alumno, $nombre, $nota){
    $conexion = getConexion();
    if (!$conexion) return false;


    if ($_SERVER["REQUEST_METHOD"] == "POST") {
        $nota = ($nota === "" ? null : $nota);

        $sql = "INSERT INTO tarea (clase_id, usuario_id, tarea, nota)
                SELECT 
                    c.id_clase,
                    u.id_usuario,
                    ?,
                    ?
                FROM clases c
                JOIN usuarios u ON u.id_usuario = (
                    SELECT id_usuario FROM usuarios 
                    WHERE CAST(AES_DECRYPT(nombre, @clave_aes) AS CHAR) = ?
                    LIMIT 1
                )
                WHERE c.nombre = ?";

        if (ejecutar($conexion, $sql, [$nombre, $nota, $alumno, $clase])) return true;

        echo "Error al agregar tarea";
        return false;
    }
}



/**
 * --------------------------------------------------
 * FUNCIÓN: datosusuarios
 * --------------------------------------------------
 * Obtiene todos los usuarios, descifrando nombre y email.
 */

/**
 * Obtiene todos los usuarios registrados.
 * DESCIFRA nombre y email con AES.
 * Usa IFNULL() para que si el usuario fue eliminado, muestre 'Usuario eliminado'.
 */
function datosusuarios(){
    $conexion = getConexion();
    if (!$conexion) return false;


    $sql = "SELECT 
                id_usuario,
                IFNULL(CAST(AES_DECRYPT(nombre, @clave_aes) AS CHAR), 'Usuario eliminado') AS nombre,
                IFNULL(CAST(AES_DECRYPT(email, @clave_aes) AS CHAR), 'Usuario eliminado') AS correo,
                rol,
                fecha_registro 
            FROM usuarios";

    $stmt = $conexion->query($sql);

    return $stmt->fetchAll(PDO::FETCH_OBJ);
}




/**
 * --------------------------------------------------
 * FUNCIÓN: datosprofesores
 * --------------------------------------------------
 * Obtiene todos los usuarios con rol 'maestro'.
 * DESCIFRA el nombre y email con AES.
 * Usa IFNULL() para manejar usuarios eliminados.
 */
function datosprofesores(){
    $conexion = getConexion();
    if (!$conexion) return false;


    $sql = "SELECT 
                id_usuario,
                IFNULL(CAST(AES_DECRYPT(nombre, @clave_aes) AS CHAR), 'Usuario eliminado') AS nombre,
                IFNULL(CAST(AES_DECRYPT(email, @clave_aes) AS CHAR), 'Usuario eliminado') AS correo,
                rol,
                fecha_registro 
            FROM usuarios
            WHERE rol = 'maestro'";

    $stmt = $conexion->query($sql);

    return $stmt->fetchAll(PDO::FETCH_OBJ);
}


/**
 * --------------------------------------------------
 * FUNCIÓN: datosusuariosnuevos
 * --------------------------------------------------
 * Obtiene usuarios nuevos con rol 'visitante' o 'alumno'.
 * Se consideran recientes los registrados en los últimos 2 días.
 * IFNULL() asegura que usuarios eliminados no rompan la consulta.
 */
function datosusuariosnuevos(){
    $conexion = getConexion();
    if (!$conexion) return false;


    $sql = "SELECT 
                id_usuario,
                IFNULL(CAST(AES_DECRYPT(nombre, @clave_aes) AS CHAR), 'Usuario eliminado') AS nombre,
                IFNULL(CAST(AES_DECRYPT(email, @clave_aes) AS CHAR), 'Usuario eliminado') AS correo,
                rol,
                fecha_registro 
            FROM usuarios
            WHERE (rol = 'alumno' OR rol = 'visitante')
              AND fecha_registro >= NOW() - INTERVAL 2 DAY";

    $stmt = $conexion->query($sql);

    return $stmt->fetchAll(PDO::FETCH_OBJ);
}



/**
 * --------------------------------------------------
 * FUNCIÓN: datosclases
 * --------------------------------------------------
 * Obtiene todas las clases con:
 * - nombre
 * - profesor asignado
 * - horario
 * - grupos asociados (concatenados)
 */
function datosclases(){
    $conexion = getConexion();
    if (!$conexion) return false;

    // Consulta que une clases, profesores y grupos
    $sql = "SELECT 
                c.id_clase,
                c.nombre, CAST(AES_DECRYPT(p.nombre, @clave_aes) AS CHAR) AS profesor,
                c.horario,
                GROUP_CONCAT(g.nombre SEPARATOR ', ') AS grupo
            FROM clases AS c
            JOIN usuarios AS p ON p.id_usuario = c.usuario_profesor
            LEFT JOIN grupos AS g ON g.clase_id = c.id_clase
            GROUP BY c.id_clase, c.nombre, p.nombre, c.horario";

    $stmt = $conexion->query($sql);

    return $stmt->fetchAll(PDO::FETCH_OBJ);
}




/**
 * --------------------------------------------------
 * FUNCIÓN: claseselecionada
 * --------------------------------------------------
 * Obtiene los datos de una clase concreta
 * a partir de su ID.
 */

function claseselecionada($clase){
     $conexion = getConexion();
    if (!$conexion) return false;
    // Consulta filtrada por ID de clase
    $sql = "SELECT 
                c.id_clase,
                c.nombre,
                CAST(AES_DECRYPT(p.nombre, @clave_aes) AS CHAR) AS profesor,
                c.horario
            FROM clases AS c
            JOIN usuarios AS p ON p.id_usuario = c.usuario_profesor
            LEFT JOIN grupos AS g ON g.clase_id = c.id_clase 
            WHERE c.id_clase = ?
            GROUP BY c.id_clase, c.nombre, p.nombre, c.horario";

    $stmt = ejecutar($conexion, $sql, [$clase]);

    return $stmt->fetchAll(PDO::FETCH_OBJ);

}
function ususelecionada($id){
    $conexion = getConexion();
   if (!$conexion) return false;
   // Consulta filtrada por ID de clase
   $sql = "SELECT 
               u.id_usuario,
               CAST(AES_DECRYPT(u.nombre, @clave_aes) AS CHAR) AS nombre,
               CAST(AES_DECRYPT(u.email, @clave_aes) AS CHAR) AS email
           FROM usuarios AS u
           WHERE u.id_usuario = ?
           GROUP BY u.id_usuario";

   $stmt = ejecutar($conexion, $sql, [$id]);

   return $stmt->fetchAll(PDO::FETCH_OBJ);

}


/**
 * --------------------------------------------------
 * FUNCIÓN: modificarclase
 * --------------------------------------------------
 * Actualiza los datos de una clase existente:
 * - nombre
 * - profesor asignado
 * - horario
 */

function modificarclase($id, $nombre, $profesor, $horario){
     $conexion = getConexion();
    if (!$conexion) return false;

    // Consulta UPDATE de la clase
    $sql = "UPDATE clases SET nombre = ?, usuario_profesor = ?, horario = ? 
    WHERE id_clase = ?";

    if (ejecutar($conexion, $sql, [$nombre, $profesor, $horario, $id])){
        return true;
    }

    }




/**
 * --------------------------------------------------
 * FUNCIÓN: crearclase
 * --------------------------------------------------
 * Inserta una nueva clase en la base de datos.
 */
function crearclase($nombre, $profesor, $horario){
    $conexion = getConexion();
    if (!$conexion) return false;
    // Inserción de nueva clase
     $sql = "INSERT INTO clases (nombre, usuario_profesor, horario) 
            VALUES (
    ?,?, ?)";

    if (ejecutar($conexion, $sql, [$nombre, $profesor, $horario])) {
        return true;
    }

    }


/**
 * --------------------------------------------------
 * FUNCIÓN: borrarclase
 * --------------------------------------------------
 * Elimina una clase existente según su ID.
 */
function borrarclase($id){
         $conexion = getConexion();
    if (!$conexion) return false;

    // Eliminación directa de la clase
     $sql = "DELETE FROM clases WHERE id_clase = ?";

    if (ejecutar($conexion, $sql, [$id])) {
        return true;
    }

}

/**
 * --------------------------------------------------
 * FUNCIÓN: crearBBDD
 * --------------------------------------------------
 * Crea la base de datos si no existe.
 * Devuelve:
 * - 0 si se creó correctamente
 * - 1 si hubo error
 */
function crearBBDD($basedatos){
    $conexion = getConexion_sinBD();
    if (!$conexion) return false;

    $sql = "CREATE DATABASE IF NOT EXISTS $basedatos";
    return $conexion->exec($sql) !== false ? 0 : 1;
}


/**
 * --------------------------------------------------
 * FUNCIÓN: crearTablas
 * --------------------------------------------------
 * Crea todas las tablas necesarias del sistema
 * y carga datos iniciales de ejemplo.
 */
function crearTablas($basedatos) {
    $conexion = getConexion();
    if (!$conexion) die("No hay conexión con la base de datos.");

    $tablas = [

        // =======================
        // TABLA USUARIOS
        // =======================
        "CREATE TABLE IF NOT EXISTS usuarios (
            id_usuario INT PRIMARY KEY AUTO_INCREMENT,
            nombre BLOB NOT NULL,
            email BLOB NOT NULL,
            rol ENUM('visitante', 'maestro', 'alumno', 'administrador') NOT NULL,
            contrasena VARCHAR(255) NOT NULL,
            fecha_registro DATETIME DEFAULT CURRENT_TIMESTAMP,
            UNIQUE (email(255))
        )",

        // =======================
        // TABLA CLASES
        // =======================
        "CREATE TABLE IF NOT EXISTS clases (
            id_clase INT PRIMARY KEY AUTO_INCREMENT,
            nombre VARCHAR(100) NOT NULL,
            usuario_profesor INT,
            horario VARCHAR(100) NOT NULL,
            UNIQUE (nombre),
            FOREIGN KEY (usuario_profesor) REFERENCES usuarios(id_usuario) ON DELETE SET NULL
        )",

        // =======================
        // TABLA MATERIALES
        // =======================
        "CREATE TABLE IF NOT EXISTS materiales (
            id_material INT PRIMARY KEY AUTO_INCREMENT,
            nombre VARCHAR(100) NOT NULL,
            descripcion TEXT,
            UNIQUE (nombre)
        )",

        // =======================
        // TABLA GRUPOS
        // =======================
        "CREATE TABLE IF NOT EXISTS grupos (
            id_grupo INT PRIMARY KEY AUTO_INCREMENT,
            nombre VARCHAR(50) NOT NULL,
            clase_id INT,
            UNIQUE (nombre, clase_id),
            FOREIGN KEY (clase_id) REFERENCES clases(id_clase) ON DELETE SET NULL
        )",

        // =======================
        // TABLA TAREAS
        // =======================
        "CREATE TABLE IF NOT EXISTS tarea (
            id_tarea INT PRIMARY KEY AUTO_INCREMENT,
            usuario_id INT,
            clase_id INT,
            tarea VARCHAR(255) NOT NULL,
            nota VARCHAR(10),
            fecha_entrega DATETIME DEFAULT CURRENT_TIMESTAMP,
            UNIQUE (usuario_id, clase_id, tarea),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id_usuario) ON DELETE SET NULL,
            FOREIGN KEY (clase_id) REFERENCES clases(id_clase) ON DELETE SET NULL
        )",

        // =======================
        // TABLA GRUPO_USUARIOS
        // =======================
        "CREATE TABLE IF NOT EXISTS grupo_usuarios (
            id_grupo_usuario INT PRIMARY KEY AUTO_INCREMENT,
            grupo_id INT,
            usuario_id INT,
            UNIQUE (grupo_id, usuario_id),
            FOREIGN KEY (grupo_id) REFERENCES grupos(id_grupo) ON DELETE SET NULL,
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id_usuario) ON DELETE SET NULL
        )",

        // =======================
        // TABLA CLASE_MATERIALES
        // =======================
        "CREATE TABLE IF NOT EXISTS clase_materiales (
            id_clase_material INT PRIMARY KEY AUTO_INCREMENT,
            clase_id INT,
            material_id INT,
            cantidad INT DEFAULT 1,
            UNIQUE (clase_id, material_id),
            FOREIGN KEY (clase_id) REFERENCES clases(id_clase) ON DELETE SET NULL,
            FOREIGN KEY (material_id) REFERENCES materiales(id_material) ON DELETE SET NULL
        )",

        // =======================
        // TABLA NOTIFICACIONES
        // =======================
        "CREATE TABLE IF NOT EXISTS notificaciones (
            id INT AUTO_INCREMENT PRIMARY KEY,
            usuario_id INT,
            mensaje VARCHAR(255) NOT NULL,
            leida TINYINT(1) DEFAULT 0,
            fecha DATETIME DEFAULT CURRENT_TIMESTAMP,
            UNIQUE (usuario_id, mensaje),
            FOREIGN KEY (usuario_id) REFERENCES usuarios(id_usuario) ON DELETE SET NULL
        )"
    ];

    foreach ($tablas as $sql) {
        $conexion->exec($sql);
    }

    // =======================
    // DATOS INICIALES
    // =======================

    // -----------------------
    // USUARIOS
    // -----------------------
    $usuarios = [
        ['Carlos Mendoza', 'carlos@academia-pintura.com', 'maestro', 'Carlos'],
        ['Laura Sánchez', 'laura@academia-pintura.com', 'maestro', 'LauraArte456'],
        ['Ana García López', 'ana.garcia@estudiante.com', 'alumno', 'AnaPincel2024'],
        ['Pedro Martínez', 'pedro.m@estudiante.com', 'alumno', 'PedroOleo789'],
        ['María Rodríguez', 'maria.r@estudiante.com', 'alumno', 'MariaAcuarela123'],
        ['admin1', 'admin1.a@administrador.com', 'administrador', 'admin1'],
        ['Luis Fernández', 'luis.f@estudiante.com', 'alumno', 'LuisCarbon456'],
        ['Sofía Torres', 'sofia.t@estudiante.com', 'alumno', 'SofiaPintura1'],
        ['Miguel Ortega', 'miguel.o@estudiante.com', 'alumno', 'MiguelArte2'],
        ['Elena Ruiz', 'elena.r@estudiante.com', 'alumno', 'ElenaAcuarela3'],
        ['admin2', 'admin2.a@administrador.com', 'administrador', 'admin2'],
    ];

    foreach ($usuarios as $u) {
        $nombre = $u[0];
        $email = $u[1];
        $rol = $u[2];
        $pass = $u[3];

        // Si el usuario ya existe no se toca: conserva su contraseña
        $existe = ejecutar($conexion, "SELECT 1 FROM usuarios WHERE email = AES_ENCRYPT(?, @clave_aes)", [$email]);
        if ($existe->fetchColumn()) continue;

        $hash = password_hash($pass, PASSWORD_DEFAULT);

        $sql = "INSERT INTO usuarios (nombre, email, rol, contrasena)
                VALUES (AES_ENCRYPT(?, @clave_aes),
                        AES_ENCRYPT(?, @clave_aes),
                        ?,
                        ?)";
        ejecutar($conexion, $sql, [$nombre, $email, $rol, $hash]);
    }

    // -----------------------
    // CLASES
    // -----------------------
    $clases = [
        ['Pintura al óleo', 'Carlos Mendoza', 'Lunes 10:00-12:00'],
        ['Acuarela básica', 'Carlos Mendoza', 'Martes 16:00-18:00'],
        ['Dibujo avanzado', 'Laura Sánchez', 'Miércoles 14:00-16:00'],
        ['Técnicas mixtas', 'Carlos Mendoza', 'Jueves 10:00-12:00'],
        ['Acuarela intermedia', 'Laura Sánchez', 'Viernes 16:00-18:00']
    ];

    foreach ($clases as $c) {
        $clase = $c[0];
        $profesor = $c[1];
        $horario = $c[2];

        $sql = "INSERT INTO clases (nombre, usuario_profesor, horario)
                VALUES (?,
                        (SELECT id_usuario FROM usuarios WHERE CAST(AES_DECRYPT(nombre,@clave_aes) AS CHAR)=? LIMIT 1),
                        ?)
                ON DUPLICATE KEY UPDATE
                usuario_profesor = VALUES(usuario_profesor),
                horario = VALUES(horario)";
        ejecutar($conexion, $sql, [$clase, $profesor, $horario]);
    }

    // -----------------------
    // MATERIALES
    // -----------------------
    $materiales = [
        ['Pintura óleo roja', 'Tubo 200ml'],
        ['Pinceles cerda', 'Juego de 3 pinceles'],
        ['Lienzo 40x50', 'Lienzo de algodón'],
        ['Papel de acuarela', 'Hoja tamaño A4, 200gr'],
        ['Acrílicos básicos', 'Juego 12 colores'],
        ['Espátulas', 'Juego de 3 espátulas']
    ];

    foreach ($materiales as $m) {
        $sql = "INSERT INTO materiales (nombre, descripcion)
                VALUES (?, ?)
                ON DUPLICATE KEY UPDATE descripcion = VALUES(descripcion)";
        ejecutar($conexion, $sql, [$m[0], $m[1]]);
    }

    // -----------------------
    // GRUPOS
    // -----------------------
    $grupos = [
        ['Grupo A', 'Pintura al óleo'],
        ['Grupo B', 'Pintura al óleo'],
        ['Grupo C', 'Acuarela básica'],
        ['Grupo D', 'Dibujo avanzado'],
        ['Grupo E', 'Técnicas mixtas'],
        ['Grupo F', 'Acuarela intermedia']
    ];

    foreach ($grupos as $g) {
        $sql = "INSERT INTO grupos (nombre, clase_id)
                VALUES (?,
                        (SELECT id_clase FROM clases WHERE nombre=? LIMIT 1))
                ON DUPLICATE KEY UPDATE clase_id = VALUES(clase_id)";
        ejecutar($conexion, $sql, [$g[0], $g[1]]);
    }

    // -----------------------
    // RELACIONES GRUPO_USUARIOS
    // -----------------------
    $grupoUsuarios = [
        ['Grupo A', 'Ana García López'],
        ['Grupo A', 'Pedro Martínez'],
        ['Grupo B', 'Ana García López'],
        ['Grupo D', 'Sofía Torres'],
        ['Grupo D', 'Miguel Ortega'],
        ['Grupo E', 'Elena Ruiz'],
        ['Grupo F', 'Luis Fernández']
    ];

    foreach ($grupoUsuarios as $gu) {
        $sql = "INSERT IGNORE INTO grupo_usuarios (grupo_id, usuario_id)
                SELECT g.id_grupo, u.id_usuario
                FROM grupos g
                JOIN usuarios u ON CAST(AES_DECRYPT(u.nombre,@clave_aes) AS CHAR) = ?
                WHERE g.nombre = ?";
        ejecutar($conexion, $sql, [$gu[1], $gu[0]]);
    }

    // -----------------------
    // RELACIONES CLASE_MATERIALES
    // -----------------------
    $claseMateriales = [
        ['Pintura al óleo', 'Pintura óleo roja', 2],
        ['Pintura al óleo', 'Pinceles cerda', 3],
        ['Pintura al óleo', 'Lienzo 40x50', 1],
        ['Acuarela básica', 'Papel de acuarela', 5],
        ['Dibujo avanzado', 'Acrílicos básicos', 2],
        ['Técnicas mixtas', 'Espátulas', 4]
    ];

    foreach ($claseMateriales as $cm) {
        $sql = "INSERT IGNORE INTO clase_materiales (clase_id, material_id, cantidad)
                SELECT c.id_clase, m.id_material, ?
                FROM clases c
                JOIN materiales m ON m.nombre=?
                WHERE c.nombre=?";
        ejecutar($conexion, $sql, [$cm[2], $cm[1], $cm[0]]);
    }

    // -----------------------
    // TAREAS
    // -----------------------
    $tareas = [
        ['Ana García López', 'Pintura al óleo', 'Primer ejercicio de sombras', 7.0],
        ['Pedro Martínez', 'Pintura al óleo', 'Primer ejercicio de sombras', 8.5],
        ['Sofía Torres', 'Dibujo avanzado', 'Boceto de retrato', 9.0],
        ['Miguel Ortega', 'Dibujo avanzado', 'Boceto de paisaje', 8.5],
        ['Elena Ruiz', 'Acuarela básica', 'Práctica de degradado', 7.5]
    ];

    foreach ($tareas as $t) {
        $sql = "INSERT IGNORE INTO tarea (usuario_id, clase_id, tarea, nota)
                SELECT u.id_usuario, c.id_clase, ?, ?
                FROM usuarios u
                JOIN clases c ON c.nombre=?
                WHERE CAST(AES_DECRYPT(u.nombre,@clave_aes) AS CHAR)=?";
        ejecutar($conexion, $sql, [$t[2], $t[3], $t[1], $t[0]]);
    }

    // -----------------------
    // NOTIFICACIONES
    // -----------------------
    $notificaciones = [
        ['Carlos Mendoza', 'notiprueba', 0],
        ['María Rodríguez', 'notiprueba', 0],
        ['Ana García López', 'notiprueba', 0],
        ['Pedro Martínez', 'notiprueba', 0],
        ['admin1', 'notiprueba', 0],
        ['Sofía Torres', 'Bienvenida al curso', 0],
        ['Miguel Ortega', 'Entrega de tarea pendiente', 0],
        ['Elena Ruiz', 'Nueva actividad disponible', 0],
        ['admin2', 'Sistema actualizado', 0]
    ];

    foreach ($notificaciones as $n) {
        $sql = "INSERT IGNORE INTO notificaciones (usuario_id, mensaje, leida)
                SELECT id_usuario, ?, ?
                FROM usuarios
                WHERE CAST(AES_DECRYPT(nombre,@clave_aes) AS CHAR)=?";
        ejecutar($conexion, $sql, [$n[1], $n[2], $n[0]]);
    }

    return 1;
}


