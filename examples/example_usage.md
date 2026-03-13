# Gintoki - Example Usage

## Single URL

With key:value headers (uses `headers.txt` in current dir when no `--headers`):

```bash
# Place headers.txt in project root, then:
python gintoki.py --url "https://api.example.com/v1/endpoint"
```

With JSON headers:

```bash
python gintoki.py --url "https://api.example.com/v1/endpoint" \
    --headers examples/headers.json \
    --params examples/params.json
```

## POST Request

```bash
python gintoki.py --url "https://api.example.com/v1/user" \
    --method POST \
    --headers examples/headers.json \
    --params examples/params.json
```

## Batch Mode

Create a batch file (e.g. `my_batch.txt`):

```
https://api.example.com/v1/endpoint1|GET|examples/headers.json|
https://api.example.com/v1/endpoint2|POST|examples/headers.json|examples/params.json
```

Run:

```bash
python gintoki.py --batch my_batch.txt --payloads examples/payload.txt
```

## With Proxy (Burp/ZAP)

```bash
python gintoki.py --url "https://api.example.com/v1/endpoint" \
    --proxy http://127.0.0.1:8080 \
    --verbose
```

## Payload File

Payloads support `{{param}}` placeholder (replaced with parameter name). Example:

```
' OR 1=1--
{{param}}' OR '1'='1
```

## Self-Test

```bash
python gintoki.py --self-test
```
