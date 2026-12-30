#!/usr/bin/env python3
"""Hosted public-repository check client. Python 3.11+, standard library only."""
import json
import os
import re
import tempfile
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

SEVERITIES = ('info', 'low', 'medium', 'high', 'critical')
OUTPUTS = ('status', 'grade', 'score', 'complete', 'findings_count', 'blocking_count',
           'check_id', 'sarif_file', 'report_file')
MAX_SARIF_RESULTS = 5000
MAX_LINE = 10_000_000


class ActionError(Exception):
    """Only fixed, safe messages belong in this exception."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Never forward an API key to a redirected destination.


def inputs(env):
    value = {k: env.get('SHOTEN_' + k.upper(), default) for k, default in (
        ('repo_url', ''), ('commit_sha', ''), ('fail_on', 'high'), ('require_complete', 'false'),
        ('list_on_leaderboard', 'false'), ('api_key', ''), ('api_url', 'https://api.shotensec.com'))}
    repo = value['repo_url']
    if not re.fullmatch(r'https://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._][A-Za-z0-9._-]{0,99}', repo):
        raise ActionError('repo-url must be https://github.com/<owner>/<repo>.')
    if repo.rsplit('/', 1)[1] in ('.', '..', '.git'):
        raise ActionError('Invalid repository name.')
    api = urlsplit(value['api_url'])
    if (api.scheme != 'https' or not api.hostname or api.username is not None or api.password is not None
            or api.query or api.fragment or api.path not in ('', '/')
            or any(c.isspace() or ord(c) < 32 for c in value['api_url'])):
        raise ActionError('api-url must be an HTTPS origin without credentials, query, or path.')
    _ = api.port  # Validate the optional port.
    if value['commit_sha'] and not re.fullmatch(r'[0-9a-f]{40}', value['commit_sha']):
        raise ActionError('commit-sha must be 40 lowercase hexadecimal characters.')
    if value['fail_on'] not in ('none', 'low', 'medium', 'high', 'critical'):
        raise ActionError('fail-on must be none, low, medium, high, or critical.')
    for key in ('require_complete', 'list_on_leaderboard'):
        if value[key] not in ('true', 'false'):
            raise ActionError('Boolean inputs must be true or false.')
    if any(ord(c) < 32 or ord(c) == 127 for c in value['api_key']):
        raise ActionError('Invalid API key format.')
    return value


def retry_delay(raw, attempt):
    try:
        delay = float(raw)
    except (ValueError, TypeError):
        try:
            delay = (parsedate_to_datetime(raw) - datetime.now(timezone.utc)).total_seconds()
        except (ValueError, TypeError, OverflowError):
            delay = 2 ** attempt
    if not 0 <= delay <= 30:
        raise ActionError('Rate limited; Retry-After exceeds the retry budget. Try again later.')
    return delay


def request_check(value):
    body = {'repo_url': value['repo_url'], 'list_on_leaderboard': value['list_on_leaderboard'] == 'true'}
    if value['commit_sha']:
        body['commit_sha'] = value['commit_sha']
    headers = {'Content-Type': 'application/json', 'Accept': 'application/json', 'User-Agent': 'shoten-action/0.1'}
    if value['api_key']:
        headers['Authorization'] = 'Bearer ' + value['api_key']
    request = Request(value['api_url'].rstrip('/') + '/v1/check', data=json.dumps(body).encode(), headers=headers, method='POST')
    opener, slept = build_opener(NoRedirect()), 0
    for attempt in range(3):
        try:
            with opener.open(request, timeout=60) as response:
                raw = response.read(8_000_001)
            if len(raw) > 8_000_000:
                raise ActionError('API response exceeds the client size limit.')
            return json.loads(raw)
        except HTTPError as exc:
            if exc.code == 429 and attempt < 2:
                delay = retry_delay(exc.headers.get('Retry-After'), attempt)
                if slept + delay > 30:
                    raise ActionError('Rate limited; retry budget exhausted. Try again later.') from None
                time.sleep(delay)
                slept += delay
                continue
            if exc.code == 404:
                raise ActionError('Repository or commit not found. This Action scans public GitHub repositories via /v1/check. For private repositories, visit https://www.shotensec.com/app. Confirm the commit is reachable from the public repository.') from None
            raise ActionError('Hosted check returned HTTP ' + str(exc.code) + '. Try again later or check your configuration.') from None


def repo_key(url):
    """The service answers in lower case, without a .git suffix."""
    return url.lower().rstrip('/').removesuffix('.git') if isinstance(url, str) else None


def redacted(value, secret):
    """A copy with the secret removed from every string value. Works on decoded text, so JSON escaping cannot hide it."""
    if not secret:
        return value
    if isinstance(value, str):
        return value.replace(secret, '[REDACTED]')
    if isinstance(value, list):
        return [redacted(v, secret) for v in value]
    if isinstance(value, dict):
        return {k: redacted(v, secret) for k, v in value.items()}
    return value


def validate_report(doc):
    if not isinstance(doc, dict) or type(doc.get('complete')) is not bool:
        raise ActionError('Invalid hosted check response.')
    findings = doc.get('findings')
    if (not isinstance(findings, list) or doc.get('details_expired') or doc.get('findings_truncated')
            or type(doc.get('findings_total')) is not int or doc['findings_total'] != len(findings)):
        raise ActionError('Hosted findings are missing, expired, or truncated; retry the check.')
    if doc.get('grade') not in ('A', 'B', 'C', 'D', 'F') or type(doc.get('score')) is not int or not 0 <= doc['score'] <= 100:
        raise ActionError('Invalid hosted grade or score.')
    if not isinstance(doc.get('check_id'), str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', doc['check_id']):
        raise ActionError('Invalid hosted check ID.')
    for f in findings:
        if (not isinstance(f, dict) or not isinstance(f.get('rule_id'), str)
                or not 1 <= len(f['rule_id']) <= 128 or not f['rule_id'].isprintable()
                or f.get('severity') not in SEVERITIES or f.get('status') not in ('fail', 'warn', 'review', 'pass', 'skip')
                or any(not isinstance(f.get(k, ''), str) for k in ('title', 'message', 'fix'))
                or (f.get('path') is not None and not isinstance(f['path'], str))):
            raise ActionError('Invalid finding in hosted response.')
    return findings


def sarif(findings, secret=''):
    """Levels come from the validated findings; only the text that is written out is redacted."""
    rules, indices, results = [], {}, []
    kept = findings
    if len(findings) > MAX_SARIF_RESULTS:   # highest severity first, confirmed before review
        kept = sorted(findings, key=lambda f: (-SEVERITIES.index(f['severity']), f['status'] not in ('fail', 'warn')))[:MAX_SARIF_RESULTS]
    for original in kept:
        f = {**redacted(original, secret), 'severity': original['severity'], 'status': original['status']}
        rule = f['rule_id']
        if rule not in indices:
            indices[rule] = len(rules)
            rules.append({'id': rule, 'shortDescription': {'text': f.get('title') or rule},
                          'help': {'text': f.get('fix') or 'Review this finding.'}})
        path = f.get('path')
        # Never emit absolute paths, traversal, or remote artifact URLs.
        if (not path or path.startswith(('/', '\\')) or '\\' in path or ':' in path
                or any(p in ('', '.', '..') for p in path.split('/'))):
            path, line = 'no file associated with this alert', 1
        else:
            line = f.get('line')
            line = line if type(line) is int and 1 <= line <= MAX_LINE else 1
        level = 'error' if f['severity'] in ('high', 'critical') else 'warning'
        if f['status'] not in ('fail', 'warn') or f['severity'] == 'info':
            level = 'note'
        results.append({'ruleId': rule, 'ruleIndex': indices[rule], 'level': level,
                        'message': {'text': f.get('message') or f.get('title') or rule},
                        'locations': [{'physicalLocation': {'artifactLocation': {'uri': quote(path, safe='/')},
                                                           'region': {'startLine': line}}}]})
    run = {'tool': {'driver': {'name': 'Shoten AI Security Scan', 'rules': rules}}, 'results': results}
    if len(kept) < len(findings):
        run['invocations'] = [{'executionSuccessful': True, 'toolExecutionNotifications': [
            {'level': 'warning', 'message': {'text': capped_note(len(findings))}}]}]
    return {'version': '2.1.0', '$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'runs': [run]}


def capped_note(total):
    return f'SARIF holds the {MAX_SARIF_RESULTS} highest-severity results of {total}; report.json holds all of them.'


def output_text(outputs):
    lines = [key + '=' + str(outputs[key]) for key in OUTPUTS]
    if any('\n' in line or '\r' in line for line in lines):
        raise ValueError('Unsafe output')
    return '\n'.join(lines) + '\n'


def append(path, text):
    """Append in one write, so a reader never sees half of it."""
    if not path:
        return
    data = text.encode('utf-8')
    handle = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    try:
        if os.write(handle, data) != len(data):
            raise OSError('Short write')
    finally:
        os.close(handle)


def main(env=None):
    env = os.environ if env is None else env
    failed = {**dict.fromkeys(OUTPUTS, ''), 'status': 'ERROR', 'complete': 'unknown',
              'findings_count': 'unknown', 'blocking_count': 'unknown'}
    outputs = failed
    summary, code = 'Shoten check ERROR: The hosted check could not be completed. Check inputs and API availability.', 2
    try:
        value = inputs(env)
        doc = request_check(value)
        findings = validate_report(doc)
        if value['commit_sha'] and doc.get('commit_sha') != value['commit_sha']:
            raise ActionError('Hosted response does not match the requested commit.')
        if repo_key(doc.get('repo_url')) != repo_key(value['repo_url']):
            raise ActionError('Hosted response does not match the requested repository.')
        # The verdict comes from the validated response; redaction below only touches what is written out.
        blocking = sum(f['status'] in ('fail', 'warn') and value['fail_on'] != 'none'
                       and SEVERITIES.index(f['severity']) >= SEVERITIES.index(value['fail_on']) for f in findings)
        status = ('FAIL' if blocking or (value['require_complete'] == 'true' and not doc['complete']) else
                  'WARN' if findings or not doc['complete'] else 'PASS')
        runner_temp = env.get('RUNNER_TEMP')
        if not runner_temp or not Path(runner_temp).is_dir():
            raise ActionError('RUNNER_TEMP must name an existing directory.')
        folder = Path(tempfile.mkdtemp(prefix='shoten-check-', dir=runner_temp)).resolve()
        report_file, sarif_file = folder / 'report.json', folder / 'results.sarif'
        report_file.write_text(json.dumps(redacted(doc, value['api_key']), indent=2), encoding='utf-8')
        sarif_file.write_text(json.dumps(sarif(findings, value['api_key']), indent=2), encoding='utf-8')
        # Re-read both artifacts before making them available to later steps.
        json.loads(report_file.read_text(encoding='utf-8'))
        json.loads(sarif_file.read_text(encoding='utf-8'))
        outputs = dict(status=status, grade=doc['grade'], score=str(doc['score']), complete=str(doc['complete']).lower(),
                       findings_count=str(len(findings)), blocking_count=str(blocking), check_id=redacted(doc['check_id'], value['api_key']),
                       sarif_file=str(sarif_file), report_file=str(report_file))
        summary = f"Shoten check {status}: grade {doc['grade']}, score {doc['score']}, {len(findings)} findings, {blocking} blocking; complete: {outputs['complete']}."
        if len(findings) > MAX_SARIF_RESULTS:
            summary += ' ' + capped_note(len(findings))
        code = 1 if status == 'FAIL' else 0
    except ActionError as exc:
        summary = 'Shoten check ERROR: ' + str(exc)
    except Exception:
        pass  # Exception text can contain credentials, URLs, headers, or remote content.
    # Outputs go last and in one piece: a verdict is only published once everything before it has worked.
    try:
        text = output_text(outputs)
        append(env.get('GITHUB_STEP_SUMMARY'), summary + '\n')
    except Exception:
        text, code = output_text(failed), 2
        summary = 'Shoten check ERROR: The job summary or outputs could not be written.'
    try:
        append(env.get('GITHUB_OUTPUT'), text)
    except Exception:
        code, summary = 2, 'Shoten check ERROR: The job outputs could not be written.'
        try:
            append(env.get('GITHUB_STEP_SUMMARY'), summary + '\n')
        except Exception:
            pass
    print(summary)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
