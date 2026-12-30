# DocForge — Blind OOB XXE  |  CTF training lab
FROM php:8.3-cli

# External entity loading over the network must work for the OOB channel.
RUN { \
      echo "allow_url_fopen = On"; \
      echo "display_errors = Off"; \
      echo "upload_max_filesize = 2M"; \
      echo "post_max_size = 2M"; \
    } > /usr/local/etc/php/conf.d/docforge.ini

# The vulnerable application.
COPY www/ /var/www/html/

# ---------------------------------------------------------------------------
#  Flag placement.
#  Multi-line file on a NON-STANDARD path. The path is exposed in the process
#  environment (FLAG_PATH) so it appears in /proc/self/environ. Readable by the
#  www-data service account.
#
#  Change per cohort:  docker compose build --build-arg FLAG='CMC{...}'
# ---------------------------------------------------------------------------
ENV FLAG_PATH=/var/www/.docforge/storage/9f3a1c/flag.txt
ARG FLAG="CMC{d3f4ult_s3t_y0ur_0wn_fl4g_v14_build_4rg}"
RUN mkdir -p /var/www/.docforge/storage/9f3a1c \
 && printf 'DocForge Internal Vault — RESTRICTED\n====================================\nflag: %s\nissued-to: cmc-training\nrotate-before: 2027-01-01\n' "$FLAG" > "$FLAG_PATH" \
 && chown -R www-data:www-data /var/www/.docforge \
 && chmod 0750 /var/www/.docforge /var/www/.docforge/storage /var/www/.docforge/storage/9f3a1c \
 && chmod 0640 "$FLAG_PATH"

# ---------------------------------------------------------------------------
#  Run the web process AS www-data from the start, with the PHP built-in server.
#
#  WHY NOT apache/php-fpm: those start as root and setuid() down to www-data at
#  runtime. On Linux, a setuid away from root clears the process "dumpable" flag,
#  which makes /proc/self/environ become root:root 0400 — so the web user can no
#  longer read its OWN environ, and the /proc/self/environ discovery step breaks.
#  A process launched directly as www-data never calls setuid, stays dumpable,
#  and can read /proc/self/environ. (This is itself a nice teaching point — see
#  docs/SOLUTION.md.)  www-data cannot bind :80, so we serve on :8080.
# ---------------------------------------------------------------------------
USER www-data
EXPOSE 8080
CMD ["php", "-S", "0.0.0.0:8080", "-t", "/var/www/html"]
