#!/usr/bin/env bash
# PrestaShop E2E stand (docs/research/prestashop_audit.md §6, contract PS6):
# two shops from the official image, the ground truth for prestashop_external.
#   ps1 http://127.0.0.1:8101/ - PrestaShop 8.2.8 on Apache with its own
#       .htaccess rules; the installer removed, the admin folder renamed
#   ps2 http://127.0.0.1:8102/ - the same release with Apache told to read
#       no .htaccess (what nginx without PrestaShop's rules looks like): the
#       installer and the admin folder left as they come, a backup copy of
#       app/config/parameters.php, a .git folder
# Both are reached by IP address, so the version cookie's domain part is
# empty (Cookie::getDomain). Passwords are made per run and masked; the
# databases are created empty here, so the image is not asked to drop them
# (PS_ERASE_DB drops ps1 and its installer then finds no database).
set -euo pipefail

PS_IMAGE=prestashop/prestashop:8.2.8-apache
DB_IMAGE=mariadb:11.4
DB_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')
ADMIN_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')
echo "::add-mask::$DB_PASSWORD"
# PHP stack traces in the stand log cut arguments to 15 characters: mask that part too
echo "::add-mask::${DB_PASSWORD:0:15}"
echo "::add-mask::$ADMIN_PASSWORD"
[ -n "${GITHUB_ENV:-}" ] && echo "NETAUDIT_E2E_PS_SECRET=$DB_PASSWORD" >> "$GITHUB_ENV"

docker network create psnet
docker run -d --name psdb --network psnet -e MARIADB_ROOT_PASSWORD="$DB_PASSWORD" \
  -e MARIADB_DATABASE=ps1 -e MARIADB_USER=ps -e MARIADB_PASSWORD="$DB_PASSWORD" "$DB_IMAGE"
for _ in $(seq 60); do
  docker exec psdb healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1 && break
  sleep 2
done
docker exec psdb healthcheck.sh --connect --innodb_initialized
docker exec psdb mariadb -uroot -p"$DB_PASSWORD" -e "CREATE DATABASE ps2; GRANT ALL ON ps2.* TO 'ps'@'%';"

for site in ps1 ps2; do
  port=$([ "$site" = ps1 ] && echo 8101 || echo 8102)
  admin=$([ "$site" = ps1 ] && echo admin-e2e || echo admin)
  docker run -d --name "$site" --network psnet -p "127.0.0.1:$port:80" \
    -e PS_INSTALL_AUTO=1 -e PS_DOMAIN="127.0.0.1:$port" -e PS_FOLDER_ADMIN="$admin" \
    -e DB_SERVER=psdb -e DB_USER=ps -e DB_PASSWD="$DB_PASSWORD" -e DB_NAME="$site" -e DB_PREFIX=ps_ \
    -e ADMIN_MAIL=e2e@example.test -e ADMIN_PASSWD="$ADMIN_PASSWORD" "$PS_IMAGE"
done

for port in 8101 8102; do
  for _ in $(seq 150); do
    [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/")" = 200 ] && break
    sleep 4
  done
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/")" = 200 ]
done

# what the release ships (research §3.2-§3.4: docs/ and composer.lock kept;
# seen in the first CI run of this stand)
for site in ps1 ps2; do
  docker exec "$site" test -f /var/www/html/docs/CHANGELOG.txt
  docker exec "$site" test -f /var/www/html/composer.lock
  docker exec "$site" sh -c 'ls -d /var/www/html/admin* /var/www/html/install* 2>/dev/null || true'
done

# ps2 gets the installer back: the image's entrypoint removes install/ after
# its automatic installation, so it is taken from the image's own unpacked
# release (a container of the same image whose entrypoint is never run),
# never from an installed shop
if ! docker exec ps2 test -d /var/www/html/install; then
  css=$(docker run --rm --entrypoint sh "$PS_IMAGE" -c \
    'find /tmp /var/www -path "*/install/theme/view.css" 2>/dev/null | head -1')
  echo "installer in the image: ${css:-none}"
  [ -n "$css" ]
  src=${css%/theme/view.css}
  docker create --name psfresh --entrypoint sh "$PS_IMAGE" >/dev/null
  docker cp "psfresh:$src" - | docker cp - ps2:/var/www/html/
  docker rm psfresh >/dev/null
  [ "$(basename "$src")" = install ] || docker exec ps2 mv "/var/www/html/$(basename "$src")" /var/www/html/install
fi
docker exec ps2 test -f /var/www/html/install/theme/view.css
docker exec ps2 test -f /var/www/html/admin/filemanager/css/style.css
docker exec ps1 rm -rf /var/www/html/install
docker exec ps1 sh -c '! ls -d /var/www/html/install /var/www/html/admin 2>/dev/null'

# ps2: no .htaccess rules at all, a backup of the configuration, a .git folder
docker exec ps2 sh -c 'echo "AccessFileName .e2e-no-htaccess" > /etc/apache2/conf-enabled/zz-e2e-no-htaccess.conf'
docker exec ps2 apachectl -k graceful
docker exec ps2 cp /var/www/html/app/config/parameters.php /var/www/html/app/config/parameters.php.bak
docker exec ps2 sh -c 'mkdir -p /var/www/html/.git && printf "[core]\n\trepositoryformatversion = 0\n" > /var/www/html/.git/config'
sleep 2
[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8102/app/config/parameters.php.bak)" = 200 ]
[ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8101/docs/CHANGELOG.txt)" = 403 ]
echo "PrestaShop stand is up"
