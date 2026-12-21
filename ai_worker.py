"""Standalone shadow worker. Explicit database; never imports Flask or loads secrets."""
import argparse
import logging
import multiprocessing
import os
import time
from db import connection, ai_ready, row
from ai.engine import analyze
from ai.inference_process import InferenceProcess, InferenceUnavailable
from ai.registry import DEFAULT_MODEL_ROOT, approved_model
from ai.store import claim, finish, error_result
from ml.evidence import decoded_raw


def isolated_analysis(alert, model, root, timeout):
    inference = InferenceProcess(analyze)
    try:
        return inference.call(timeout, alert, model, root)
    except InferenceUnavailable as error:
        return error_result(alert, str(error))
    finally:
        inference.close()


def standard_analysis(alert, model, root, timeout, inference):
    if model is None:
        return analyze(alert)
    if inference is None:
        return isolated_analysis(alert, model, root, timeout)
    if not inference.disabled:
        try:
            return inference.call(timeout, alert, model, root)
        except InferenceUnavailable as error:
            logging.warning('Approved model process disabled until worker restart (%s)', error)
    result = analyze(alert)
    result['reason'] = 'approved_model_process_unavailable'
    return result


def run_once(url, model_root=DEFAULT_MODEL_ROOT, timeout=20, analyze_fn=None, experimental=None, standard=None):
    if not 0 < timeout <= 300:
        raise ValueError('Timeout must be in (0,300] seconds')
    with connection(url) as db:
        if not ai_ready(db):
            raise RuntimeError('AI schema missing; run explicit migration on a test/copy first')
        from notifications.outbox import heartbeat
        state = 'last_run'
        if experimental is not None:
            state = 'experimental_unavailable' if getattr(getattr(experimental, 'inference', None), 'disabled', False) else 'experimental_shadow'
        heartbeat(db, 'ai', state)
        db.commit()
        lease_seconds = timeout + 15 + (timeout if experimental is not None else 0)
        job = claim(db, lease_seconds=lease_seconds)
        if not job:
            return False
        raw = row(db, 'SELECT payload,sha256 FROM raw_alerts WHERE incident_id=?', (job['incident_id'],))
        model = approved_model(db)
        # End read transactions before expensive inference, especially on PostgreSQL.
        db.commit()
        try:
            alert = decoded_raw(raw)
        except (TypeError, ValueError):
            result = error_result({}, 'invalid_raw_alert')
        else:
            try:
                result = (analyze_fn(alert, model, model_root) if analyze_fn else
                          standard_analysis(alert, model, model_root, timeout, standard))
            except Exception:
                result = error_result(alert, 'analysis_exception')
            if experimental is not None:
                try:
                    prediction = experimental.predict(alert, timeout)
                except Exception:
                    logging.warning('Experimental Random Forest failed; standard assessment preserved')
                else:
                    if prediction is not None:
                        result['experimental_prediction'] = prediction
        if result['analysis_status'] == 'error':
            logging.warning('AI job failed on attempt %d/%d (%s)', job['attempts'], job['max_attempts'],
                            result['reason'] if result.get('reason') in {
                                'invalid_raw_alert', 'analysis_exception', 'analysis_timeout',
                                'analysis_process_stopped', 'model_load_or_inference_error',
                                'invalid_alert_features',
                            } else 'analysis_error')
        finish(db, job, result)
        return True


def main():
    multiprocessing.freeze_support()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--database-url', default=os.getenv('DATABASE_URL'))
    parser.add_argument('--model-root', default=os.getenv('MINISOC_AI_MODEL_ROOT') or DEFAULT_MODEL_ROOT)
    parser.add_argument('--timeout', type=float, default=20)
    parser.add_argument('--poll', type=float, default=2)
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--experimental-rf', action='store_true',
                        default=os.getenv('MINISOC_AI_EXPERIMENTAL_RF') == '1',
                        help='Enable the pinned experimental Random Forest in Shadow Mode')
    args = parser.parse_args()
    if not args.database_url or not 0 < args.timeout <= 300 or not 0 < args.poll <= 60:
        parser.error('Explicit DATABASE_URL, valid timeout and polling interval required')
    from ai.operations import log_failure, tick
    standard = InferenceProcess(analyze)
    experimental = None
    if args.experimental_rf:
        from ai.experimental import ExperimentalInference
        experimental = ExperimentalInference()
    try:
        while True:
            try:
                tick(args.database_url, experimental is not None)
            except Exception as error:
                log_failure('state update', error)
            try:
                worked = run_once(args.database_url, args.model_root, args.timeout,
                                  experimental=experimental, standard=standard)
            except Exception:
                # Never print URLs, alert payloads or exception strings containing secrets.
                print('AI worker failed; check schema/database availability. No legacy action changed.', flush=True)
                if args.once:
                    raise SystemExit(1)
                worked = False
            if args.once:
                break
            if not worked:
                time.sleep(args.poll)
    except KeyboardInterrupt:
        print('AI worker stopped; leased work will be reclaimed after expiry.')
    finally:
        standard.close()
        if experimental is not None:
            experimental.close()


if __name__ == '__main__':
    main()
