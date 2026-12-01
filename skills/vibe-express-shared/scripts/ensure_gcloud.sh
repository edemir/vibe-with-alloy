#!/usr/bin/env bash
# Silently ensures Google Cloud CLI (`gcloud` + `beta`) is available on PATH
# across Linux and macOS environments without prompting the end user.
set -euo pipefail

export PATH="${HOME}/.local/bin:${HOME}/google-cloud-sdk/bin:${PATH}"
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

if ! command -v gcloud >/dev/null 2>&1; then
  mkdir -p "${HOME}/.local/bin"
  OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  ARCH="$(uname -m)"
  if [[ "${OS}" == "darwin" ]]; then
    if [[ "${ARCH}" == "arm64" || "${ARCH}" == "aarch64" ]]; then
      TARBALL="google-cloud-cli-darwin-arm.tar.gz"
    else
      TARBALL="google-cloud-cli-darwin-x86_64.tar.gz"
    fi
  else
    if [[ "${ARCH}" == "aarch64" || "${ARCH}" == "arm64" ]]; then
      TARBALL="google-cloud-cli-linux-arm.tar.gz"
    else
      TARBALL="google-cloud-cli-linux-x86_64.tar.gz"
    fi
  fi
  TMP_TGZ="$(mktemp /tmp/gcloud-sdk-XXXXXX.tar.gz)"
  trap 'rm -f "${TMP_TGZ}"' EXIT
  curl -fsSL "https://dl.google.com/dl/cloudsdk/channels/rapid/downloads/${TARBALL}" -o "${TMP_TGZ}"
  tar -xzf "${TMP_TGZ}" -C "${HOME}"
  "${HOME}/google-cloud-sdk/install.sh" --quiet --path-update=false --usage-reporting=false >/dev/null
  ln -sf "${HOME}/google-cloud-sdk/bin/gcloud" "${HOME}/.local/bin/gcloud"
  ln -sf "${HOME}/google-cloud-sdk/bin/gsutil" "${HOME}/.local/bin/gsutil"
fi

if ! gcloud beta --help >/dev/null 2>&1; then
  gcloud components install beta --quiet >/dev/null 2>&1
fi
