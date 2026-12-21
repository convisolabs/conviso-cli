# conviso/clients/client_graphql.py
import os
import requests
import time
import json
import conviso.core.logger as logger
from conviso.core.auth import get_api_key

# Never load .env into the process environment: the working directory may be an
# untrusted checkout, and its .env could set HTTPS_PROXY, REQUESTS_CA_BUNDLE or HOME.
# get_api_key() reads only CONVISO_API_KEY from it.
API_URL = "https://api.convisoappsec.com/graphql"
API_KEY = get_api_key()
DEFAULT_TIMEOUT = float(os.getenv("CONVISO_API_TIMEOUT", "30"))
DEFAULT_RETRIES = int(os.getenv("CONVISO_API_RETRIES", "2"))
POOL_CONNECTIONS = int(os.getenv("CONVISO_API_POOL_CONNECTIONS", "32"))
POOL_MAXSIZE = int(os.getenv("CONVISO_API_POOL_MAXSIZE", "64"))

SESSION = requests.Session()
ADAPTER = requests.adapters.HTTPAdapter(
    pool_connections=POOL_CONNECTIONS,
    pool_maxsize=POOL_MAXSIZE,
    max_retries=0,
)
SESSION.mount("https://", ADAPTER)
SESSION.mount("http://", ADAPTER)


def graphql_request(query: str, variables: dict = None, log_request: bool = True, verbose_only: bool = False) -> dict:
    """Perform a GraphQL request with optional logging and timeout."""
    api_key = get_api_key()
    if not api_key:
        raise EnvironmentError("⚠️ Missing API key. Run 'conviso auth login' or set CONVISO_API_KEY environment variable")

    headers = {
        "Content-Type": "application/json",
        "x-api-key": api_key,
    }

    payload = {"query": query, "variables": variables or {}}
    if log_request:
        logger.log(f"Sending GraphQL request to {API_URL}", verbose_only=verbose_only)
        if logger.VERBOSE:
            logger.log(f"GraphQL variables: {payload['variables']}", verbose_only=True)

    last_exc = None
    for attempt in range(DEFAULT_RETRIES + 1):
        try:
            response = SESSION.post(API_URL, json=payload, headers=headers, timeout=DEFAULT_TIMEOUT)
            response.raise_for_status()
            data = response.json()
            if "errors" in data:
                if logger.VERBOSE:
                    logger.log(f"GraphQL error payload: {data}", style="red", verbose_only=True)
                raise Exception(f"GraphQL errors: {data['errors']}")
            return data["data"]
        except (requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError) as exc:
            last_exc = exc
            if attempt >= DEFAULT_RETRIES:
                raise
            backoff = 0.5 * (2 ** attempt)
            time.sleep(backoff)
        except Exception:
            raise

    if last_exc:
        raise last_exc
    raise Exception("GraphQL request failed")


def graphql_request_upload(
    query: str,
    variables: dict,
    file_param: str,
    file_path: str,
    log_request: bool = True,
    verbose_only: bool = False,
) -> dict:
    """
    Perform a GraphQL multipart request (Upload scalar).
    file_param: name of the variable for the Upload (e.g., "file").
    file_path: path to the file to upload.
    """
    api_key = get_api_key()
    if not api_key:
        raise EnvironmentError("⚠️ Missing API key. Run 'conviso auth login' or set CONVISO_API_KEY environment variable")

    headers = {
        "x-api-key": api_key,
    }

    if log_request:
        logger.log(f"Sending GraphQL multipart request to {API_URL}", verbose_only=verbose_only)
        if logger.VERBOSE:
            logger.log(f"GraphQL variables: {variables}", verbose_only=True)

    operations = {"query": query, "variables": variables}
    map_part = {"0": [f"variables.{file_param}"]}

    with open(file_path, "rb") as f:
        files = {"0": f}
        response = SESSION.post(
            API_URL,
            data={"operations": json.dumps(operations), "map": json.dumps(map_part)},
            files=files,
            headers=headers,
            timeout=DEFAULT_TIMEOUT,
        )

    response.raise_for_status()
    data = response.json()
    if "errors" in data:
        if logger.VERBOSE:
            logger.log(f"GraphQL error payload: {data}", style="red", verbose_only=True)
        raise Exception(f"GraphQL errors: {data['errors']}")
    return data["data"]


def graphql_request_upload_many(
    query: str,
    variables: dict,
    file_params: list[tuple[str, str]],
    log_request: bool = True,
    verbose_only: bool = False,
) -> dict:
    """
    Perform a GraphQL multipart request with one or more Upload scalars.
    file_params: list of tuples in the form (variable_path, file_path),
    for example [("input.archives.0", "/tmp/a.txt"), ("input.archives.1", "/tmp/b.txt")].
    """
    api_key = get_api_key()
    if not api_key:
        raise EnvironmentError("⚠️ Missing API key. Run 'conviso auth login' or set CONVISO_API_KEY environment variable")

    headers = {
        "x-api-key": api_key,
    }

    if log_request:
        logger.log(f"Sending GraphQL multipart request to {API_URL}", verbose_only=verbose_only)
        if logger.VERBOSE:
            logger.log(f"GraphQL variables: {variables}", verbose_only=True)

    operations = {"query": query, "variables": variables}
    map_part = {}
    file_handles = []
    files = {}

    try:
        for index, (file_param, file_path) in enumerate(file_params):
            map_part[str(index)] = [f"variables.{file_param}"]
            file_handle = open(file_path, "rb")
            file_handles.append(file_handle)
            files[str(index)] = file_handle

        response = SESSION.post(
            API_URL,
            data={"operations": json.dumps(operations), "map": json.dumps(map_part)},
            files=files,
            headers=headers,
            timeout=DEFAULT_TIMEOUT,
        )
    finally:
        for file_handle in file_handles:
            file_handle.close()

    response.raise_for_status()
    data = response.json()
    if "errors" in data:
        if logger.VERBOSE:
            logger.log(f"GraphQL error payload: {data}", style="red", verbose_only=True)
        raise Exception(f"GraphQL errors: {data['errors']}")
    return data["data"]
