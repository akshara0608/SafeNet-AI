# Publishing the model as a GitHub release

`ml/model/safenet_model_v2.pkl` is stored with Git LFS. GitHub zip
downloads and some build checkouts contain only the 134-byte LFS
pointer instead of the model.

On Vercel, the simplest fix is to turn on Git LFS for the project
(Project Settings, Git, Git Large File Storage), so the build checks out
the real file. A release asset is the fallback: if the build still finds
a pointer, `scripts/fetch_model.py` downloads the file from `MODEL_URL`
and checks its sha256. With neither, the build fails on purpose rather
than deploying an app that cannot score URLs.

Replace `OWNER/REPO` below with the repository that will hold the
release. Creating a release needs write access to it.

## 1. Get the real model file

```bash
git clone https://github.com/OWNER/REPO.git
```

```bash
cd REPO
```

```bash
git lfs install
```

```bash
git lfs pull --include="ml/model/safenet_model_v2.pkl"
```

## 2. Verify it

```bash
ls -l ml/model/safenet_model_v2.pkl
```

Expected size: 119399067 bytes. A size of about 134 bytes means LFS
did not download it.

```bash
shasum -a 256 ml/model/safenet_model_v2.pkl
```

Expected hash (the `oid` in the LFS pointer):

```
1db955ff176599b5d3b6ef9e78561a4629d8c4790c42ad33337d37fa3daa59b7
```

Stop if it does not match.

## 3. Create the release

Requires the GitHub CLI, signed in with `gh auth login`.

```bash
gh release create model-v2 ml/model/safenet_model_v2.pkl --repo OWNER/REPO --title "SafeNet AI model v2" --notes "Random Forest model safenet_model_v2.pkl. sha256: 1db955ff176599b5d3b6ef9e78561a4629d8c4790c42ad33337d37fa3daa59b7"
```

Without the CLI: on GitHub, open Releases, then Draft a new release,
create the tag `model-v2`, attach the `.pkl` file and publish.

Release assets can be up to 2 GiB, so the 119 MB file is fine.

## 4. Check the download URL

The asset URL follows this pattern:

```
https://github.com/OWNER/REPO/releases/download/model-v2/safenet_model_v2.pkl
```

Confirm it serves the full file:

```bash
curl -sIL https://github.com/OWNER/REPO/releases/download/model-v2/safenet_model_v2.pkl | grep -iE "^HTTP|content-length"
```

The last `HTTP` line should be `200` and the last `content-length`
should be `119399067`.

## 5. Point Vercel at it

In the Vercel dashboard, open the project, then Settings, Environment
Variables, and set (for Production and Preview):

| Key | Value |
| --- | --- |
| `MODEL_URL` | the URL from step 4 |

Save and redeploy. The build log should show
`Downloading model...` and then `Model downloaded:`. A checksum error
means the asset is not the file verified in step 2.

## Notes

- **Repository must be public.** `fetch_model.py` downloads without
  credentials, so assets on a private repository return 404. For a
  private repository, host the file elsewhere over https (for example
  a storage bucket with a public or signed URL).
- **Updating the model.** Retrain, commit the new file through LFS,
  then publish a new tag (for example `model-v3`) instead of replacing
  the asset on `model-v2`. Update `MODEL_URL`. The script checks
  against the hash in the committed LFS pointer, so the release and the
  commit must match. If the build checkout has no model file at all
  (no pointer to read the hash from), set `EXPECTED_SHA256` in Vercel
  so the download is still checked.
- **Library versions.** The pickle must load with the
  `scikit-learn`, `numpy` and `scipy` versions in `requirements.txt`.
  Retrain or re-pin if `joblib.load` fails or warns about versions.
