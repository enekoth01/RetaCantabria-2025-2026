#!/bin/bash


fecha=$(date +"%d-%m-%Y")
# host, user y password se leen de ~/.my.cnf (permisos 600), fuera del repositorio
mysqldump --defaults-extra-file="$HOME/.my.cnf" academia > /backups/respaldo$fecha.sql 2>/dev/null
