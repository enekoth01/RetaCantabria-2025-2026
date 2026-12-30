<?php

// Las credenciales se leen de variables de entorno: no se guardan en el repositorio.
define("HOST", getenv("DB_HOST") ?: "localhost");
define("USERNAME", getenv("DB_USER") ?: "");
define("PASSWORD", getenv("DB_PASSWORD") ?: "");
define("DATABASE", "academia");
// Clave para cifrar nombres y correos (32 caracteres). Si cambia, los datos ya cifrados no se pueden leer.
define("AES_KEY", getenv("DB_AES_KEY") ?: "");
