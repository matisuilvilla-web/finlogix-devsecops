FROM nginxinc/nginx-unprivileged:stable-alpine

USER root
RUN apk update \
    && apk upgrade --no-cache \
    && apk del --no-cache nginx-module-geoip nginx-module-image-filter nginx-module-njs nginx-module-xslt \
    && apk add --no-cache 'nginx>=1.30.7' \
    && rm -f /etc/nginx/nginx.conf.apk-new \
    && chown -R 101:101 /etc/nginx /var/log/nginx /var/cache/nginx \
    && rm -rf /var/cache/apk/*

ENV BACKEND_UPSTREAM=backend:8000

COPY --chown=101:101 nginx.conf.template /etc/nginx/templates/default.conf.template
COPY --chown=101:101 html/ /usr/share/nginx/html/

USER 101

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/nginx-health"]
