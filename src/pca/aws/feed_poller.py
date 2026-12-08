"""AWS Lambda: when a vendor-feed snapshot lands in S3, post each new release to the intake service.

The function holds only the ingest key (from Secrets Manager or an env var) and an S3 read grant on the feed prefix;
it cannot approve or publish anything.
"""

from __future__ import annotations

import json
import os
import urllib.request
from collections.abc import Callable


def _post(url: str, body: dict, key: str) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"content-type": "application/json", "x-api-key": key})
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 - the URL is our own service, from configuration
        return json.loads(resp.read())


def handler(event: dict, context=None, *, read: Callable[[str, str], bytes] | None = None, post: Callable[[str, dict, str], dict] | None = None) -> dict:
    api = os.environ["PCA_API_URL"].rstrip("/")
    key = os.environ["PCA_INGEST_KEY"]
    if read is None:
        import boto3  # only in the Lambda runtime

        s3 = boto3.client("s3")
        read = lambda b, k: s3.get_object(Bucket=b, Key=k)["Body"].read()  # noqa: E731
    post = post or _post
    results = {"posted": 0, "duplicates": 0, "errors": 0}
    for rec in event.get("Records", []):
        bucket, key_ = rec["s3"]["bucket"]["name"], rec["s3"]["object"]["key"]
        snapshot = json.loads(read(bucket, key_))
        for rel in snapshot.get("releases", []):
            try:
                post(f"{api}/v1/releases", {"release_id": rel["release_id"]}, key)
                results["posted"] += 1
            except Exception as e:  # noqa: BLE001 - one bad release must not stop the batch
                if "409" in str(e):
                    results["duplicates"] += 1
                else:
                    results["errors"] += 1
    return results
