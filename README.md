# Frivane website

The published site is built from `public/`. Download links are placeholders; they are filled in for the newest [Frivane release](https://github.com/Frivane/frivane/releases).

## How a release reaches the site

1. The release contains `downloads.json` with the names, sizes and SHA-256 of the macOS and Android files and optionally Windows, the Linux installer and the OpenWrt packages; a platform without a signed entry opens the release page, and `downloads.json.sig`, an Ed25519 signature made offline with the release key.
2. The `Site` workflow runs every hour, on every change of this repository, and on request. It reads the public release and checks:
   - the signature, with the public key committed in `release/public-key.pem`;
   - that the signed list belongs to this very release and contains only the expected fields and file names;
   - that each file has the signed size and SHA-256, by downloading it;
   - that the version is not older than `release/pinned.json` or the one already on the site.
3. The finished site is searched for private data: addresses, home directories, keys, tokens, invitations, e-mail addresses and unexpected files or hosts. A finding names the file and the rule, never the value, because the build log is public.
4. If everything matches, the site is published. Otherwise the workflow fails and the site stays as it was.

Every page loads Google Tag Manager (container `GTM-PP76XNF5`), which runs one Google Analytics 4 tag on frivane.com only; nothing else is loaded from other sites, and the pages send no referrer. The privacy page says what Google receives and how to opt out. The content policy in every page allows only the Google Tag Manager and Google Analytics hosts; the check refuses a page without the policy or the container.

No keys or tokens are stored in this repository. The job that reads the release cannot publish, and the job that publishes does not run code from the release.

This protects against a replaced or unfinished release file. It does not protect against someone who controls this repository or the GitHub account.

## Preparing a release

```sh
python3 tools/make_downloads.py VERSION path/to/macOS.zip path/to/Android.apk downloads.json [windows=FILE linux=get-frivane.sh openwrt-apk-x86_64=FILE ...]
openssl pkeyutl -sign -rawin -inkey RELEASE_KEY.pem -in downloads.json -out downloads.json.sig
gh workflow run Site --repo Frivane/frivane.github.io
```

Upload both files to the release before starting the workflow. GitHub turns off the hourly schedule after 60 days without repository activity, so the last command is part of every release.

## Checks

```sh
python3 -m unittest discover -s tools
```
