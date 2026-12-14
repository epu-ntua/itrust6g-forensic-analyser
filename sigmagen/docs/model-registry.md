# Sigmagen model in the GitLab package registry

> **Not in use.** Prod runs the model on the shared Ollama (`LLM_PROVIDER=ollama`) and
> downloads nothing; local docker-compose downloads it from Hugging Face. The registry path was
> never used because the package registry has no space left. This guide is kept for a rollback
> to the in-pod model. See [`../../MODEL_DOWNLOAD.md`](../../MODEL_DOWNLOAD.md).

The local LLM (`models/Qwen3-1.7B-SigmaRL`, one 3.4 GB `model.safetensors`) is **not** stored in git.
It lives in the GitLab **generic package registry** as a versioned tarball:

| | |
|---|---|
| GitLab | `https://gitlab.epu.ntua.gr` (dev repo `itrust6g/forensics-backend`) |
| Package | `sigmagen-model` (type: generic) |
| Files per version | `Qwen3-1.7B-SigmaRL.tar`, `Qwen3-1.7B-SigmaRL.tar.sha256` |
| Download URL | `https://gitlab.epu.ntua.gr/api/v4/projects/<PROJECT_ID>/packages/generic/sigmagen-model/<VERSION>/Qwen3-1.7B-SigmaRL.tar` |

The tar contains the folder itself, so extracting it into `models/` recreates
`models/Qwen3-1.7B-SigmaRL/`, which is what `LOCAL_MODEL_DIR` points to.

---

## One-time setup

### 1. Check the package registry is enabled

Project → **Settings → General → Visibility, project features, permissions** → **Package registry** on.
Afterwards it shows up under **Deploy → Package registry**.

### 2. Check the upload size limit

The tar is about 3.4 GB. Self-managed GitLab allows generic packages up to **5 GB** by default. An admin can check or raise the limit at
**Admin → Settings → CI/CD → Package registry → Package file size limits → Generic package**.
Uploads that are too big fail with `413` / `400 file is too large`.

### 3. Create an upload token

**Personal access token**: User settings → **Access tokens**, scope `api`, short expiry.
(A project access token or deploy token with `write_package_registry` also works.)

Keep it out of git. Put it in your shell for the session:

```bash
export GITLAB_TOKEN=glpat-xxxxxxxxxxxxxxxx
```

### 4. Create a read-only download token (for k8s later)

Project → **Settings → Repository → Deploy tokens** → scope **`read_package_registry`** only.
Write down the username and token. The cluster will use this to fetch the model, so it never needs your personal token.

---

## First upload

Run from `sigmagen/` in **Git Bash** (needs `curl`, `tar` and `sha256sum`, which all come with Git for Windows).
You need ~3.5 GB of free space in your temp directory, because the tar is built there and deleted afterwards.

**Git Bash:**

```bash
cd sigmagen
export GITLAB_TOKEN=glpat-xxxxxxxxxxxxxxxx
./scripts/publish_model.sh 1.0.0
```

**PowerShell** (`export` doesn't exist there; set the variable with `$env:`, and call Git Bash by full path,
because a bare `bash` in PowerShell starts WSL's bash, which doesn't see `$env:` variables):

```powershell
cd sigmagen
$env:GITLAB_TOKEN = "glpat-xxxxxxxxxxxxxxxx"
& "C:\Program Files\Git\bin\bash.exe" ./scripts/publish_model.sh 1.0.0
```

The same applies to every `export ...` and `VAR=... command` line in this guide: in PowerShell, write
`$env:VAR = "..."` on its own line first. For the manual `curl` commands, type `curl.exe`, because in
Windows PowerShell 5.1 `curl` is an alias for `Invoke-WebRequest`. Or just run them in Git Bash.

The script:

1. checks the folder has `config.json` and `*.safetensors`,
2. finds the numeric project ID (which also checks the token),
3. **refuses** if `sigmagen-model 1.0.0` already exists,
4. makes an uncompressed tar (leaving out the HF `.cache/` folder) and its `.sha256`,
5. uploads both files and prints the download URL.

Other targets can be set with env vars: `GITLAB_URL`, `GITLAB_PROJECT`, `PACKAGE_NAME`, or a second argument for a different model folder:

```bash
GITLAB_PROJECT=other-group/other-repo ./scripts/publish_model.sh 1.0.0 ./models/SomeOtherModel
```

```powershell
$env:GITLAB_PROJECT = "other-group/other-repo"
& "C:\Program Files\Git\bin\bash.exe" ./scripts/publish_model.sh 1.0.0 ./models/SomeOtherModel
```

### Manual equivalent (if you can't run the script)

```bash
PROJECT_ID=$(curl -s -H "PRIVATE-TOKEN: $GITLAB_TOKEN" \
  "https://gitlab.epu.ntua.gr/api/v4/projects/itrust6g%2Fforensics-backend" | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)

tar --exclude='.cache' -cf Qwen3-1.7B-SigmaRL.tar -C models Qwen3-1.7B-SigmaRL
sha256sum Qwen3-1.7B-SigmaRL.tar > Qwen3-1.7B-SigmaRL.tar.sha256

BASE="https://gitlab.epu.ntua.gr/api/v4/projects/$PROJECT_ID/packages/generic/sigmagen-model/1.0.0"
curl --fail-with-body -H "PRIVATE-TOKEN: $GITLAB_TOKEN" --upload-file Qwen3-1.7B-SigmaRL.tar        "$BASE/Qwen3-1.7B-SigmaRL.tar"
curl --fail-with-body -H "PRIVATE-TOKEN: $GITLAB_TOKEN" --upload-file Qwen3-1.7B-SigmaRL.tar.sha256 "$BASE/Qwen3-1.7B-SigmaRL.tar.sha256"
```

---

## Check the upload

1. UI: **Deploy → Package registry → sigmagen-model → 1.0.0**. Both files should be listed, with the tar at ~3.4 GB.
2. Download it into an empty folder, then check the hash and extract:

```bash
mkdir -p /tmp/model-check && cd /tmp/model-check
BASE="https://gitlab.epu.ntua.gr/api/v4/projects/$PROJECT_ID/packages/generic/sigmagen-model/1.0.0"
curl -fLO -H "PRIVATE-TOKEN: $GITLAB_TOKEN" "$BASE/Qwen3-1.7B-SigmaRL.tar"
curl -fLO -H "PRIVATE-TOKEN: $GITLAB_TOKEN" "$BASE/Qwen3-1.7B-SigmaRL.tar.sha256"
sha256sum -c Qwen3-1.7B-SigmaRL.tar.sha256        # -> Qwen3-1.7B-SigmaRL.tar: OK
tar -xf Qwen3-1.7B-SigmaRL.tar                     # -> ./Qwen3-1.7B-SigmaRL/
```

With the read-only deploy token, use basic auth instead of `PRIVATE-TOKEN`:

```bash
curl -fLO --user "<deploy-token-username>:<deploy-token>" "$BASE/Qwen3-1.7B-SigmaRL.tar"
```

---

## Updating the model later

**Every change of weights = a new version. Never re-upload to an existing version.**
(GitLab allows duplicate files by default, but a download then gets the newest file without telling you,
and nothing records which weights a deployment actually used.)

1. Put the new weights in `models/Qwen3-1.7B-SigmaRL/`, or a new folder if it's a different model.
2. Test locally: `sigmagen status`, then `sigmagen generate -t T1110 -p local`.
3. Publish with the next version number:

   ```bash
   cd sigmagen
   export GITLAB_TOKEN=glpat-...
   ./scripts/publish_model.sh 1.1.0                                  # same model, new weights
   ./scripts/publish_model.sh 1.0.0 ./models/Qwen3-4B-SigmaRL        # different model: new folder, own versions
   ```

   (`PACKAGE_NAME` stays `sigmagen-model`. The file name inside the version comes from the folder, so different models don't clash.)

4. Point the consumers at the new version. Today that's only manual downloads; later it will be the version pinned in the k8s init container.
5. Optional cleanup of old versions, once nothing uses them:

   ```bash
   # list versions + their package ids
   curl -s -H "PRIVATE-TOKEN: $GITLAB_TOKEN" \
     "https://gitlab.epu.ntua.gr/api/v4/projects/$PROJECT_ID/packages?package_name=sigmagen-model"
   # delete one
   curl -X DELETE -H "PRIVATE-TOKEN: $GITLAB_TOKEN" \
     "https://gitlab.epu.ntua.gr/api/v4/projects/$PROJECT_ID/packages/<package_id>"
   ```

   Or in the UI: **Deploy → Package registry → version → Delete**.

Optional safety net: **Settings → Packages and registries → Duplicate packages** → disallow duplicates for generic packages.
GitLab then rejects re-uploads to an existing version itself.

---

## Troubleshooting

| Symptom | Cause |
|---|---|
| `401 Unauthorized` | Token expired, wrong scope (needs `api` / `write_package_registry` to upload), or wrong GitLab host |
| `403 Forbidden` | You need at least Developer role on the project to publish |
| `404` on upload | Package registry is disabled for the project, or the project path/ID is wrong |
| `413` / `file is too large` | Generic package size limit is below ~3.4 GB (see setup step 2), or a reverse proxy in front of GitLab limits body size |
| `already exists — pick a new version` | Intended: bump the version |
| `sha256sum -c` fails | Download was cut off. Fetch it again (`curl -C -` resumes) |
