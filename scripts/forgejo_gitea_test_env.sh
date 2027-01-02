#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 3 || $2 != -- || ! $1 =~ ^(forgejo|gitea|both)$ ]]; then
  echo "Usage: bash $0 {forgejo|gitea|both} -- command [args...]" >&2
  exit 2
fi
selection=$1
shift 2

export MSYS_NO_PATHCONV=1
state_dir=$(mktemp -d)
pids=()
cleanup() {
  local pid file cid
  local containers=()
  for pid in "${pids[@]}"; do
    kill "$pid" >/dev/null 2>&1 || true
  done
  for pid in "${pids[@]}"; do
    wait "$pid" >/dev/null 2>&1 || true
  done
  for file in "$state_dir"/*.container; do
    [[ -f $file ]] || continue
    while IFS= read -r cid; do
      if [[ -n $cid ]]; then
        containers+=("$cid")
      fi
    done <"$file"
  done
  if (( ${#containers[@]} )); then
    docker rm -fv "${containers[@]}" >/dev/null 2>&1 || true
  fi
  rm -rf "$state_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

pull_image() {
  local image=$1
  local max_retries=${DOCKER_PULL_RETRIES:-3}
  local delay=${DOCKER_PULL_RETRY_DELAY:-5}
  local attempt=1
  local max_attempts status

  if [[ ! $max_retries =~ ^[0-9]+$ ]]; then
    echo "DOCKER_PULL_RETRIES must be a non-negative integer, got: $max_retries" >&2
    return 1
  fi
  if [[ ! $delay =~ ^[0-9]+$ ]]; then
    echo "DOCKER_PULL_RETRY_DELAY must be a non-negative integer, got: $delay" >&2
    return 1
  fi

  if docker image inspect "$image" >/dev/null 2>&1; then
    return 0
  fi

  max_attempts=$((10#$max_retries + 1))
  delay=$((10#$delay))
  while true; do
    status=0
    if docker pull "$image" >&2; then
      return 0
    else
      status=$?
    fi

    if (( attempt >= max_attempts )); then
      echo "Failed to pull $image after $max_attempts attempt(s) (exit $status)" >&2
      return "$status"
    fi

    echo "Warning: docker pull $image failed (attempt $attempt/$max_attempts, exit $status); retrying in ${delay}s..." >&2
    if (( delay > 0 )); then
      sleep "$delay"
      delay=$((delay * 2))
    fi
    attempt=$((attempt + 1))
  done
}

start() {
  local binary=$1 image=$2 container url token port
  pull_image "$image"
  container=$(docker run --detach --publish 127.0.0.1::3000 \
    --env GITEA__database__DB_TYPE=sqlite3 \
    --env GITEA__security__INSTALL_LOCK=true \
    --env GITEA__server__DISABLE_SSH=true \
    --env GITEA__service__DISABLE_REGISTRATION=true \
    "$image")
  printf '%s\n' "$container" >"$state_dir/$binary.container"
  port=$(docker port "$container" 3000/tcp)
  url="http://$port"

  local ready=false
  for ((attempt = 0; attempt < 60; attempt++)); do
    if curl --disable --fail --silent --max-time 2 "$url/api/v1/version" >/dev/null; then
      ready=true
      break
    fi
    sleep 1
  done
  if [[ $ready != true ]]; then
    echo "$binary did not start at $url" >&2
    return 1
  fi

  docker exec --user git "$container" "$binary" admin user create --config /data/gitea/conf/app.ini \
    --username integration --email integration@example.invalid --random-password --admin >/dev/null
  token=$(docker exec --user git "$container" "$binary" admin user generate-access-token --config /data/gitea/conf/app.ini \
    --username integration --token-name integration --scopes all --raw)
  if [[ ! $token =~ ^[[:xdigit:]]+$ ]]; then
    echo "Could not generate a token for $binary" >&2
    return 1
  fi

  printf 'header = "Authorization: token %s"\n' "$token" |
    curl --disable -K - --fail --silent --show-error --max-time 30 \
      --header 'Content-Type: application/json' \
      --data '{"name":"connector-lifecycle","private":true,"auto_init":true,"default_branch":"main"}' \
      "$url/api/v1/user/repos" >/dev/null

  printf '%s\n' "$url" >"$state_dir/$binary.url"
  printf '%s\n' "$token" >"$state_dir/$binary.token"
  echo "$binary fixture ready at $url" >&2
}

load_env() {
  local binary=$1 prefix=$2 url token
  url=$(<"$state_dir/$binary.url")
  token=$(<"$state_dir/$binary.token")
  export "${prefix}_TEST_URL=$url" "${prefix}_TEST_TOKEN=$token"
}

if [[ $selection == both ]]; then
  start forgejo codeberg.org/forgejo/forgejo:10 &
  forgejo_pid=$!
  pids+=("$forgejo_pid")

  start gitea gitea/gitea:1.23 &
  gitea_pid=$!
  pids+=("$gitea_pid")

  forgejo_status=0
  gitea_status=0
  wait "$forgejo_pid" || forgejo_status=$?
  wait "$gitea_pid" || gitea_status=$?
  pids=()

  if (( forgejo_status != 0 || gitea_status != 0 )); then
    exit 1
  fi

  load_env forgejo FORGEJO
  load_env gitea GITEA
elif [[ $selection == forgejo ]]; then
  start forgejo codeberg.org/forgejo/forgejo:10
  load_env forgejo FORGEJO
elif [[ $selection == gitea ]]; then
  start gitea gitea/gitea:1.23
  load_env gitea GITEA
fi
"$@"
