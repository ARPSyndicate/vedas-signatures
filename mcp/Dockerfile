FROM python:3.12.13-slim-bookworm@sha256:4766d8b510c428e595d74b9cc5bbb2fae8e26316fffb4adc89908d79aacd58a2 AS builder
ARG TARGETARCH
ENV UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv UV_LINK_MODE=copy
WORKDIR /app
RUN pip install --no-cache-dir uv==0.11.17
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
RUN uv sync --locked --no-dev --no-install-project
COPY src/ ./src/
RUN uv sync --locked --no-dev --no-editable --compile-bytecode
COPY deploy/install_validator.py /tmp/install_validator.py
RUN python /tmp/install_validator.py "$TARGETARCH" /opt/validator

FROM python:3.12.13-slim-bookworm@sha256:4766d8b510c428e595d74b9cc5bbb2fae8e26316fffb4adc89908d79aacd58a2
ENV PATH=/opt/venv/bin:$PATH VEDAS_DATA=/var/lib/vedas PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN groupadd -g 10001 vedas     && useradd -u 10001 -g 10001 -M -d /var/lib/vedas -s /usr/sbin/nologin vedas     && install -d -m 0700 -o 10001 -g 10001 /var/lib/vedas     && python -c 'import ctypes; ctypes.CDLL("libseccomp.so.2")'
COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /opt/validator/nuclei /usr/bin/nuclei
COPY --from=builder /opt/validator/LICENSE.md /usr/share/doc/nuclei/LICENSE.md
COPY LICENSE NOTICE /usr/share/doc/vedas-mcp/
USER 10001:10001
WORKDIR /var/lib/vedas
ENTRYPOINT ["vedas-mcp"]
CMD ["http"]
