# Dataset Layout

Each case follows:

`dataset/raw/<CVE-ID>/`

- `upstream/<project>/`: vulnerable upstream repository checkout
- `downstream/<project>/`: real downstream repository checkouts
- `poc/`: PoC repository or files
- `artifacts/`: optional jars/poms/patches/notes
- `notes.txt`: free-form notes for the case

Metadata files under `dataset/metadata/`:

- `upstream_downstream_pairs.csv`
- `dataset_match_info.json`
- `download_status.json`
- `failed_downloads.json`
