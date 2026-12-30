<?php

// Las credenciales se leen de variables de entorno: no se guardan en el repositorio.
define("HOST", getenv("DB_HOST") ?: "localhost");
define("USERNAME", getenv("DB_USER") ?: "");
define("PASSWORD", getenv("DB_PASSWORD") ?: "");
define("DATABASE", "academia");
