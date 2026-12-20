# SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
#
# SPDX-License-Identifier: MIT

ARG BASE_IMAGE

FROM ${BASE_IMAGE}

LABEL \
        org.opencontainers.image.title="Nginx" \
        org.opencontainers.image.description="Web server" \
        org.opencontainers.image.url="https://hub.docker.com/r/nfrastack/nginx" \
        org.opencontainers.image.documentation="https://github.com/nfrastack/container-nginx/blob/main/README.md" \
        org.opencontainers.image.source="https://github.com/nfrastack/container-nginx.git" \
        org.opencontainers.image.authors="Nfrastack <code@nfrastack.com>" \
        org.opencontainers.image.vendor="Nfrastack <https://www.nfrastack.com>" \
        org.opencontainers.image.licenses="MIT"

ARG \
        NGINX_VERSION="release-1.31.11" \
        NGINX_REPO_URL="https://github.com/nginx/nginx" \
        NGINX_USER=nginx \
        NGINX_GROUP=www-data \
        NGINX_MODULE_ACME_REPO_URL="https://github.com/nginx/nginx-acme" \
        NGINX_MODULE_ACME_VERSION="v0.4.2" \
        NGINX_MODULE_AUTH_LDAP_REPO_URL="https://github.com/kvspb/nginx-auth-ldap" \
        NGINX_MODULE_AUTH_LDAP_VERSION="241200eac8e4acae74d353291bd27f79e5ca3dc4" \
        NGINX_MODULE_BLOCK_BOTS_REPO_URL="https://github.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker" \
        NGINX_MODULE_BLOCK_BOTS_VERSION="V4.2026.12.6310" \
        NGINX_MODULE_BROTLI_REPO_URL="https://github.com/google/ngx_brotli" \
        NGINX_MODULE_BROTLI_VERSION="53e0fb55f250f48fe80c0ddbf6c0f7103cdbaae1" \
        NGINX_MODULE_COOKIE_FLAG_REPO_URL="https://github.com/AirisX/nginx_cookie_flag_module" \
        NGINX_MODULE_COOKIE_FLAG_VERSION="c4ff449318474fbbb4ba5f40cb67ccd54dc595d4" \
        NGINX_MODULE_MORE_HEADERS_REPO_URL="https://github.com/openresty/headers-more-nginx-module" \
        NGINX_MODULE_MORE_HEADERS_VERSION="21066f7eed72e4de4f6ec47b93e8d5f36c38b84a" \
        GIT_SHA

ENV \
    IMAGE_NAME="nfrastack/nginx" \
    IMAGE_REPO_URL="https://github.com/nfrastack/container-nginx/"

COPY CHANGELOG.md /usr/src/container/CHANGELOG.md
COPY LICENSE /usr/src/container/LICENSE
COPY README.md /usr/src/container/README.md

RUN echo "" && \
    set -a && \
    eval "$(nfx info)" && \
    BUILD_ENV=" \
                container/CONTAINER_ENABLE_SCHEDULING=TRUE \
                container/CONTAINER_ENABLE_LOGROTATE=TRUE \
            " && \
    nfx build log image && \
    case "$(cat /etc/os-release | grep VERSION_ID | cut -d = -f 2 | cut -d . -f 1,2 | cut -d _ -f 1)" in \
        3.[5-9] | 3.1[0-6] ) alpine_ssl=libressl ;; \
        3.1[7-9]* | 3.2[0-9] ) alpine_ssl=openssl ;; \
        *) : ;; \
    esac ; \
    case "$(cat /etc/os-release | grep VERSION_ID | cut -d = -f 2 | cut -d . -f 1,2 | cut -d _ -f 1 | sed 's|"||g')" in \
        3.2[1-9] | 13 ) \
            acme=true \
            alpine_cargo=" \
                            cargo \
                            clang \
                            clang-libclang \
                         "; \
            debian_cargo=" \
                            cargo \
                            clang \
                            libclang-dev \
                         " ; \
        ;; \
        *) : ;; \
    esac ; \
    \
    NGINX_BUILD_DEPS_ALPINE=" \
                                gcc \
                                gd-dev \
                                geoip-dev \
                                libc-dev \
                                ${alpine_ssl}-dev \
                                libxslt-dev \
                                linux-headers \
                                make \
                                pcre-dev \
                                perl-dev \
                                zlib-dev \
                            " \
                            && \
    ACME_BUILD_DEPS_ALPINE=" \
                                ${alpine_cargo} \
                            " && \
    ACME_BUILD_DEPS_DEBIAN=" \
                                ${debian_cargo} \
                            " && \
    BROTLI_BUILD_DEPS_ALPINE=" \
                                autoconf \
                                automake \
                                cmake \
                                g++ \
                                libtool \
                            " \
                            && \
    AUTH_LDAP_BUILD_DEPS_ALPINE=" \
                                openldap-dev \
                                " \
                                && \
    AUTH_LDAP_BUILD_DEPS_DEBIAN=" \
                                libldap2-dev \
                                " \
                                && \
    BROTLI_BUILD_DEPS_DEBIAN=" \
                                make \
                             " \
                             && \
    NGINX_BUILD_DEPS_DEBIAN=" \
                                build-essential \
                                libgd-dev \
                                libgeoip-dev \
                                libpcre2-dev \
                                libperl-dev \
                                libssl-dev \
                                libxml2-dev \
                                libxslt1-dev \
                                zlib1g-dev \
                            " \
                            && \
    NGINX_RUN_DEPS_ALPINE="     \

                                brotli-libs \
                                gd \
                                geoip \
                                libldap \
                                libxml2 \
                                libxslt \
                                pcre \
                                perl \
                           " \
                           && \
    \
    NGINX_RUN_DEPS_DEBIAN=" \
                                geoip-bin \
                                libbrotli1 \
                                git \
                                libgd3 \
                                libgeoip1 \
                                libpcre2-8-0 \
                                libxml2 \
                                libxslt1.1 \
                                openssl \
                                perl \
                                zlib1g \
                            " \
                            && \
    sed -i "/www-data/d" /etc/group* && \
    nfx user add --uid 80 --gid 82 --group "${NGINX_GROUP}" --home /var/cache/nginx --shell /sbin/nologin "${NGINX_USER}" && \
    nfx package update && \
    nfx package upgrade && \
    nfx package install \
                    ACME_BUILD_DEPS \
                    AUTH_LDAP_BUILD_DEPS \
                    NGINX_BUILD_DEPS \
                    BROTLI_BUILD_DEPS \
                    && \
    nfx file create-folder /www && \
    nfx file create-folder --owner "${NGINX_USER}:${NGINX_GROUP}" /var/log/nginx && \
    if [ "${acme}" = "true" ] || [ "${acme}" = "TRUE" ]; then nfx build repo clone ${NGINX_MODULE_ACME_REPO_URL} ${NGINX_MODULE_ACME_VERSION} /usr/src/acme; fi && \
    GIT_REPO_SRC_NGINX_ACME=/usr/src/acme && \
    nfx build repo clone ${NGINX_MODULE_AUTH_LDAP_REPO_URL} ${NGINX_MODULE_AUTH_LDAP_VERSION} /usr/src/nginx-auth-ldap && \
    GIT_REPO_SRC_NGINX_AUTH_LDAP=/usr/src/nginx-auth-ldap && \
    nfx build repo clone ${NGINX_MODULE_BROTLI_REPO_URL} ${NGINX_MODULE_BROTLI_VERSION} /usr/src/ngx-brotli && \
    GIT_REPO_SRC_NGX_BROTLI=/usr/src/ngx-brotli && \
    nfx build repo clone ${NGINX_MODULE_COOKIE_FLAG_REPO_URL} ${NGINX_MODULE_COOKIE_FLAG_VERSION} /usr/src/nginx-cookie-flag-module && \
    GIT_REPO_SRC_NGINX_COOKIE_FLAG_MODULE=/usr/src/nginx-cookie-flag-module && \
    nfx build repo clone ${NGINX_MODULE_MORE_HEADERS_REPO_URL} ${NGINX_MODULE_MORE_HEADERS_VERSION} /usr/src/headers-more-nginx-module && \
    GIT_REPO_SRC_HEADERS_MORE_NGINX_MODULE=/usr/src/headers-more-nginx-module && \
    nfx build repo clone ${NGINX_MODULE_BLOCK_BOTS_REPO_URL} ${NGINX_MODULE_BLOCK_BOTS_VERSION} /usr/src/nginx-ultimate-bad-bot-blocker && \
    GIT_REPO_SRC_NGINX_ULTIMATE_BAD_BOT_BLOCKER=/usr/src/nginx-ultimate-bad-bot-blocker && \
    nfx build repo clone ${NGINX_REPO_URL} ${NGINX_VERSION} /usr/src/nginx && \
    cd /usr/src/nginx && \
    nfx build log add "Nginx" "${NGINX_VERSION}" "${NGINX_REPO_URL}" && \
    nfx build log add "Nginx Acme Module" "${NGINX_MODULE_ACME_VERSION}" "${NGINX_MODULE_ACME_REPO_URL}" && \
    nfx build log add "Nginx AuthLDAP Module" "${NGINX_MODULE_AUTH_LDAP_VERSION}" "${NGINX_MODULE_AUTH_LDAP_REPO_URL}" && \
    nfx build log add "Nginx Brotli Module" "${NGINX_MODULE_BROTLI_VERSION}" "${NGINX_MODULE_BROTLI_REPO_URL}" && \
    nfx build log add "Nginx Cookie Flag Module" "${NGINX_MODULE_COOKIE_FLAG_VERSION}" "${NGINX_MODULE_COOKIE_FLAG_REPO_URL}" && \
    nfx build log add "Nginx More Headers Module" "${NGINX_MODULE_MORE_HEADERS_VERSION}" "${NGINX_MODULE_MORE_HEADERS_REPO_URL}" && \
    nfx build log add "Nginx Block Bots Module" "${NGINX_MODULE_BLOCK_BOTS_VERSION}" "${NGINX_MODULE_BLOCK_BOTS_REPO_URL}" && \
    mv auto/configure . && \
    case "${distro}:${variant}" in \
        alpine-3.[5-9] ) cc_flag="" ;; \
        *) cc_flag="-Wno-vla-parameter" ;; \
    esac ; \
    if [ "${acme}" = "true" ] || [ "${acme}" = "TRUE" ]; then acmemodule_flag="                --add-module=${GIT_REPO_SRC_NGINX_ACME}" ; fi; \
    ./configure \
                --prefix=/etc/nginx \
                --sbin-path=/usr/sbin/nginx \
                --modules-path=/usr/lib/nginx/modules \
                --conf-path=/etc/nginx/server.conf \
                --error-log-path=/dev/null \
                --http-log-path=/dev/null \
                --pid-path=/var/run/nginx.pid \
                --lock-path=/var/run/nginx.lock \
                --http-client-body-temp-path=/var/cache/nginx/client_temp \
                --http-proxy-temp-path=/var/cache/nginx/proxy_temp \
                --http-fastcgi-temp-path=/var/cache/nginx/fastcgi_temp \
                --http-uwsgi-temp-path=/var/cache/nginx/uwsgi_temp \
                --http-scgi-temp-path=/var/cache/nginx/scgi_temp \
                --user=${NGINX_USER} \
                --group=${NGINX_GROUP} \
                ${acmemodule_flag} \
                --add-module=${GIT_REPO_SRC_NGINX_AUTH_LDAP} \
                --add-module=${GIT_REPO_SRC_NGX_BROTLI} \
                --add-module=${GIT_REPO_SRC_NGINX_COOKIE_FLAG_MODULE} \
                --add-module=${GIT_REPO_SRC_HEADERS_MORE_NGINX_MODULE} \
                --with-cc-opt="${cc_flag} -s" \
                --with-compat \
                --with-file-aio \
                --with-http_addition_module \
                --with-http_auth_request_module \
                --with-http_dav_module \
                --with-http_geoip_module=dynamic \
                --with-http_gunzip_module \
                --with-http_gzip_static_module \
                --with-http_image_filter_module=dynamic \
                --with-http_mp4_module \
                --with-http_perl_module=dynamic \
                --with-http_random_index_module \
                --with-http_realip_module \
                --with-http_secure_link_module \
                --with-http_slice_module \
                --with-http_ssl_module \
                --with-http_stub_status_module \
                --with-http_sub_module \
                --with-http_v2_module \
                --with-http_v3_module \
                --with-http_xslt_module=dynamic \
                --with-mail \
                --with-mail_ssl_module \
                --with-stream \
                --with-stream_geoip_module=dynamic \
                --with-stream_realip_module \
                --with-stream_ssl_module \
                --with-stream_ssl_preread_module \
                --with-threads \
                --without-http_memcached_module \
                && \
    make -j$(getconf _NPROCESSORS_ONLN) && \
    make install && \
    mkdir -p /container/data/nginx/templates/server && \
    cp -R /etc/nginx/mime.types /container/data/nginx/templates/server/mime.types.template && \
    rm -rf \
            /etc/nginx/* \
            && \
    mkdir -p \
            /etc/nginx/sites.available \
            /etc/nginx/sites.enabled \
            /usr/share/nginx/html \
            && \
    ln -s ../../usr/lib/nginx/modules /etc/nginx/modules && \
    strip /usr/sbin/nginx* && \
    strip /usr/lib/nginx/modules/*.so && \
    \
    mkdir -p    \
                /container/data/nginx/blockbots \
            && \
    cp -R \
                ${GIT_REPO_SRC_NGINX_ULTIMATE_BAD_BOT_BLOCKER}/bots.d/bad-referrer-words.conf \
                ${GIT_REPO_SRC_NGINX_ULTIMATE_BAD_BOT_BLOCKER}/bots.d/blacklist-ips.conf \
                ${GIT_REPO_SRC_NGINX_ULTIMATE_BAD_BOT_BLOCKER}/bots.d/blacklist-user-agents.conf \
                ${GIT_REPO_SRC_NGINX_ULTIMATE_BAD_BOT_BLOCKER}/bots.d/blockbots.conf \
                ${GIT_REPO_SRC_NGINX_ULTIMATE_BAD_BOT_BLOCKER}/bots.d/custom-bad-referrers.conf \
                ${GIT_REPO_SRC_NGINX_ULTIMATE_BAD_BOT_BLOCKER}/bots.d/ddos.conf \
                ${GIT_REPO_SRC_NGINX_ULTIMATE_BAD_BOT_BLOCKER}/bots.d/whitelist-domains.conf \
                ${GIT_REPO_SRC_NGINX_ULTIMATE_BAD_BOT_BLOCKER}/bots.d/whitelist-ips.conf \
                ${GIT_REPO_SRC_NGINX_ULTIMATE_BAD_BOT_BLOCKER}/conf.d/globalblacklist.conf \
            /container/data/nginx/blockbots/ \
            && \
    \
    nfx package install \
                    NGINX_RUN_DEPS \
                    && \
    \
    nfx package remove \
                    ACME_BUILD_DEPS \
                    AUTH_LDAP_BUILD_DEPS \
                    BROTLI_BUILD_DEPS \
                    NGINX_BUILD_DEPS \
                    && \
    nfx package cleanup && \
    nfx build sbom snapshot

COPY rootfs /


