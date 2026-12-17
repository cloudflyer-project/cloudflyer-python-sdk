FROM python:3.10-slim-bookworm

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY pyproject.toml README.md ./
COPY cfsolver cfsolver

ARG PIP_INDEX_URL=https://pypi.org/simple
RUN pip install --no-cache-dir ".[proxy]"

# Official linksocks release (v1.5.1). The relay opens its egress through the
# configured upstream proxy, so no local patch is carried (see REF_VERSIONS.toml
# [pywssocks] in the cloudfetch repo). Override with a PyPI spec when GitHub is
# unreachable, e.g. PYWSSOCKS_REF=pywssocks==1.5.1.
ARG PYWSSOCKS_REF=git+https://github.com/linksocks/pywssocks.git@cc5249e
RUN pip install --no-cache-dir --force-reinstall --no-deps "$PYWSSOCKS_REF"

EXPOSE 8080

CMD ["python", "-m", "cfsolver", "proxy", "-H", "0.0.0.0", "-P", "8080"]
