// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { AsyncLocalStorage } from 'node:async_hooks';
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { types } from 'node:util';
import {
  context as globalContext,
  trace,
  SpanStatusCode,
  SpanKind,
  defaultTextMapGetter,
  defaultTextMapSetter,
  ROOT_CONTEXT,
} from '@opentelemetry/api';
import type { Context, Span, Counter, Histogram, Gauge } from '@opentelemetry/api';
import { W3CTraceContextPropagator, ExportResultCode } from '@opentelemetry/core';
import {
  TracerProvider,
  BatchSpanProcessor,
  ParentBasedSampler,
  TraceIdRatioBasedSampler,
} from '@opentelemetry/sdk-trace';
import type { SpanExporter, SpanProcessor } from '@opentelemetry/sdk-trace';
import {
  MeterProvider,
  PeriodicExportingMetricReader,
  AggregationType,
  InstrumentType,
} from '@opentelemetry/sdk-metrics';
import type { PushMetricExporter } from '@opentelemetry/sdk-metrics';
import { resourceFromAttributes } from '@opentelemetry/resources';
import { OTLPTraceExporter } from '@opentelemetry/exporter-trace-otlp-http';
import { OTLPMetricExporter } from '@opentelemetry/exporter-metrics-otlp-http';
import { KitError, COMPONENTS, APPLICATION_SIGNAL } from '@arkenivajs/core';
import type {
  Telemetry,
  MeasureOptions,
  OperationOptions,
  ApplicationOptions,
  Plugin,
} from '@arkenivajs/core';
import {
  captureAbortSignal,
  copyData,
  freezeData,
  SEMVER_PATTERN,
  within,
} from '@arkenivajs/core/support';
export type { Telemetry, MeasureOptions } from '@arkenivajs/core';

/** Primitive attribute values accepted by the bounded telemetry policy. */
export type TelemetryAttributeValue = string | number | boolean;
/** Immutable primitive attributes; each key/value still requires policy approval. */
export type TelemetryAttributes = Readonly<Record<string, TelemetryAttributeValue>>;
/** Export policy owns an isolated SDK and never replaces a process-global provider. */
export interface TelemetryOptions {
  readonly service: ApplicationOptions['service'];
  readonly mode?: 'off' | 'minimal' | 'standard' | 'detailed';
  readonly samplingRatio?: number;
  readonly endpoint?: string;
  readonly allowInsecureLoopback?: boolean;
  readonly exportTimeoutMs?: number;
  readonly exportIntervalMs?: number;
  readonly spanQueueCapacity?: number;
  readonly maxActiveSpans?: number;
  readonly maxInstruments?: number;
  readonly maxSeriesPerInstrument?: number;
  readonly instanceId?: string;
  readonly workload?: Readonly<{
    namespace?: string;
    pod?: string;
    container?: string;
    node?: string;
  }>;
  readonly labelValues?: Readonly<Record<string, readonly TelemetryAttributeValue[]>>;
}
/** Extra controls expose safe correlation, lifecycle and an explicitly native escape hatch. */
export interface ManagedTelemetry extends Telemetry {
  /** Inbound resources must not inherit the registering request's trace scope. */
  withoutScope<T>(work: () => T): T;
  withRemoteContext<T>(headers: Readonly<Record<string, string | undefined>>, work: () => T): T;
  traceHeaders(): Readonly<{ traceparent?: string; tracestate?: string }>;
  currentTraceId(): string | undefined;
  resource(): TelemetryAttributes;
  status(): Readonly<{ mode: string; metrics: boolean; tracing: boolean; globalProvider: false }>;
  stats(): Readonly<{
    spansStarted: number;
    spansEnded: number;
    droppedSpans: number;
    pendingSpans: number;
    activeSpans: number;
    exportFailures: number;
    droppedMetrics: number;
    instruments: number;
    metricSeries: number;
  }>;
  close(options?: OperationOptions): Promise<void>;
  native(): Readonly<{ traces: TracerProvider | undefined; metrics: MeterProvider | undefined }>;
}
const invalid = (message: string) => new KitError({ code: 'EK_CONFIG_INVALID', message });

/** Read only an own data field; unrelated carrier fields never need inspection. */
function ownField<T>(input: unknown, name: string): T | undefined {
  if (!input || typeof input !== 'object' || types.isProxy(input) || Array.isArray(input))
    throw invalid('Telemetry input must be a plain record');
  const prototype = Object.getPrototypeOf(input);
  if (prototype !== Object.prototype && prototype !== null)
    throw invalid('Telemetry input must be a plain record');
  const descriptor = Object.getOwnPropertyDescriptor(input, name);
  if (descriptor && !('value' in descriptor))
    throw invalid('Telemetry input must use data properties');
  return descriptor?.value as T | undefined;
}
const positive = (n: number) => Number.isSafeInteger(n) && n > 0;

/** Validate deadlines before SDK export or shutdown can begin. */
function deadlineOptions(input: OperationOptions, fallback: number) {
  const requested = ownField<unknown>(input, 'timeoutMs'),
    signal = ownField<unknown>(input, 'signal'),
    timeoutMs = requested === undefined ? fallback : requested;
  if (typeof timeoutMs !== 'number' || !positive(timeoutMs))
    throw invalid('Telemetry timeout must be a positive integer');
  return Object.freeze({
    timeoutMs,
    ...(signal === undefined ? {} : { signal: captureAbortSignal(signal) }),
  });
}
const namePattern = /^[a-zA-Z][a-zA-Z0-9_.-]{0,127}(?![\s\S])/;
// Socket dimensions are framework-owned and may never be widened by a label catalog.
const socketLabels = new Set(['network.transport', 'server.kind', 'protocol', 'outcome']);
const httpTransportLabels = new Set(['url.scheme', 'network.protocol.version']);
const labels = new Set([
  ...socketLabels,
  ...httpTransportLabels,
  'routing.kind',
  'routing.outcome',
  'routing.match',
  'graphql.kind',
  'graphql.outcome',
  'graphql.category',
  'graphql.field_group',
  'graphql.result',
  'graphql.queue_class',
  'graphql.subscription_type',
  'kafka.cluster',
  'kafka.topic',
  'kafka.partition',
  'kafka.outcome',
  'scim.operation',
  'scim.resource',
  'scim.direction',
  'scim.outcome',
  'saml.operation',
  'saml.outcome',
  'spid.operation',
  'spid.outcome',
  'cie.operation',
  'cie.outcome',
  'realtime.protocol',
  'realtime.reason',
  'proxy.outcome',
  'magiclink.operation',
  'magiclink.intent',
  'magiclink.outcome',
  'grpc.operation',
  'grpc.side',
  'grpc.outcome',
  'soap.operation',
  'soap.outcome',
  'json.operation',
  'json.outcome',
  'xml.operation',
  'xml.outcome',
  'pdf.operation',
  'sftp.operation',
  'amqp.operation',
  'amqp.outcome',
  'sftp.outcome',
  'pdf.outcome',
  'xlsx.operation',
  'xlsx.outcome',
  'ldap.operation',
  'ldap.outcome',
  'webhook.operation',
  'security.http.operation',
  'security.http.outcome',
  'webhook.outcome',
  'upload.method',
  'upload.outcome',
  'mail.operation',
  'mail.outcome',
  'mail.error',
  'compression.operation',
  'compression.outcome',
  'csv.operation',
  'csv.outcome',
  'codes.operation',
  'codes.symbology',
  'codes.outcome',
  'socket.kind',
  'socket.event',
  'socket.outcome',
  'dns.operation',
  'dns.type',
  'dns.resolver',
  'dns.outcome',
  'route',
  'method',
  'status_code',
  'peer.service',
  'db.system.name',
  'db.operation.name',
  'pool',
  'driver',
  'service',
  'exporter',
  'reason',
  'state',
  'kind',
  'direction',
  'operation',
]);
const fixed: Record<string, readonly TelemetryAttributeValue[]> = {
  'cie.operation': [
    'begin_authentication',
    'consume_authentication',
    'metadata',
    'verify_federation_trust',
    'health',
    'bootstrap',
  ],
  'cie.outcome': [
    'ok',
    'federation',
    'assurance',
    'configuration',
    'closed',
    'not_ready',
    'cancelled',
    'timeout',
    'unavailable',
  ],
  'spid.operation': [
    'begin_authentication',
    'consume_authentication',
    'metadata',
    'verify_federation_trust',
    'health',
    'bootstrap',
  ],
  'spid.outcome': [
    'ok',
    'federation',
    'assurance',
    'configuration',
    'closed',
    'not_ready',
    'cancelled',
    'timeout',
    'unavailable',
  ],
  'routing.kind': ['handler', 'http', 'discovery', 'unselected'],
  'routing.outcome': ['ok', 'rejected', 'error', 'timeout', 'aborted'],
  'routing.match': ['matched', 'unmatched'],
  'graphql.kind': ['query', 'mutation', 'subscription', 'invalid'],
  'graphql.outcome': ['ok', 'rejected', 'error', 'timeout', 'aborted'],
  'graphql.category': ['authorization', 'complexity', 'size', 'policy'],
  'graphql.field_group': ['business', 'metadata'],
  'graphql.result': ['publish', 'deliver', 'drop'],
  'graphql.queue_class': ['admission', 'writes'],
  'graphql.subscription_type': ['websocket'],
  'kafka.outcome': [
    'connected',
    'connect-error',
    'authentication-error',
    'assigned',
    'revoked',
    'offset-committed',
    'offset-error',
    'consumer-error',
    'lag-unavailable',
    'native-uninstrumented',
  ],
  'realtime.protocol': ['websocket', 'sse'],
  'realtime.reason': [
    'closed',
    'shutdown',
    'backpressure',
    'authorization',
    'idle',
    'provider',
    'invalid_message',
  ],
  'proxy.outcome': ['ok', 'error'],
  'scim.operation': ['list', 'get', 'create', 'replace', 'patch', 'delete', 'discovery', 'invalid'],
  'scim.resource': ['Users', 'Groups', 'discovery', 'unknown'],
  'scim.direction': ['request', 'response'],
  'scim.outcome': [
    'ok',
    'rejected',
    'conflict',
    'precondition',
    'unavailable',
    'unknown',
    'cancelled',
    'timeout',
  ],
  'saml.operation': [
    'begin_login',
    'consume_response',
    'metadata',
    'begin_logout',
    'consume_logout_response',
    'bootstrap',
  ],
  'saml.outcome': [
    'ok',
    'signature',
    'assertion',
    'replay',
    'configuration',
    'cancelled',
    'timeout',
    'unavailable',
  ],
  'magiclink.operation': ['startup', 'issue', 'consume', 'revoke'],
  'magiclink.intent': ['none', 'login', 'email-verify', 'account-recover'],
  'magiclink.outcome': ['ok', 'error', 'expired', 'replay', 'rejected'],
  'grpc.operation': ['unary', 'serverStream', 'native'],
  'grpc.side': ['client', 'server'],
  'grpc.outcome': ['ok', 'error', 'cancelled', 'deadline', 'rejected'],
  'soap.operation': ['startup', 'createClient', 'call', 'nativeCall'],
  'soap.outcome': ['ok', 'error', 'fault'],
  'json.operation': ['parse', 'stringify', 'validate', 'transform'],
  'json.outcome': ['ok', 'error', 'invalid'],
  'xml.operation': ['parse', 'stringify', 'xsd-guard', 'xsd-schema', 'xsd-gate', 'validate-xsd'],
  'xml.outcome': ['ok', 'error', 'invalid'],
  'pdf.operation': ['create', 'inspect', 'extract', 'merge', 'add'],
  'sftp.operation': ['connect', 'upload', 'download', 'list', 'rename', 'exec'],
  'amqp.operation': ['connect', 'publish', 'subscribe', 'health', 'unsubscribe'],
  'amqp.outcome': [
    'ok',
    'error',
    'confirmed',
    'unroutable',
    'unknown',
    'connect',
    'disconnect',
    'reconnect',
    'policy',
    'delivered',
    'acked',
    'nacked',
    'redelivered',
    'handler-error',
    'ack-uncertain',
  ],
  'sftp.outcome': ['ok', 'error'],
  'pdf.outcome': ['ok', 'error'],
  'xlsx.operation': ['open', 'read', 'write'],
  'xlsx.outcome': ['ok', 'error'],
  'ldap.operation': ['find', 'groups', 'search', 'verify', 'ping'],
  'ldap.outcome': ['ok', 'error', 'timeout'],
  'webhook.operation': ['sign', 'verify', 'send'],
  'security.http.operation': ['issue', 'verify'],
  'security.http.outcome': ['ok', 'error'],
  'webhook.outcome': ['ok', 'error'],
  'upload.method': ['POST', 'PUT'],
  'upload.outcome': ['ok', 'error'],
  'mail.operation': ['send', 'verify'],
  'mail.outcome': ['ok', 'partial', 'rejected', 'error'],
  'mail.error': [
    'none',
    'config',
    'connection',
    'tls',
    'auth',
    'envelope',
    'message',
    'stream',
    'timeout',
    'cancelled',
    'closed',
    'other',
  ],
  'compression.operation': ['gzip', 'gunzip', 'create_zip', 'iterate_zip'],
  'compression.outcome': ['ok', 'error', 'cancelled'],
  'csv.operation': ['parse', 'stringify'],
  'csv.outcome': ['ok', 'error', 'cancelled'],
  'codes.operation': ['encode', 'decode'],
  'codes.symbology': ['QR', 'CODE128', 'EAN13', 'detect'],
  'codes.outcome': ['ok', 'error'],
  'network.transport': ['tcp', 'udp', 'unix'],
  'url.scheme': ['http', 'https'],
  'network.protocol.version': ['1.0', '1.1', '2'],
  'server.kind': ['tcp', 'tls', 'udp', 'unix'],
  protocol: ['tcp', 'tls', 'udp', 'unix'],
  outcome: ['ok', 'error', 'timeout', 'capacity'],
  'socket.kind': ['tcp', 'tls', 'udp', 'unix'],
  'socket.event': [
    'connection',
    'rejected',
    'active',
    'read',
    'write',
    'pending',
    'handler',
    'received',
    'sent',
    'dropped',
    'handshake',
    'error',
  ],
  'socket.outcome': ['ok', 'error', 'timeout', 'capacity'],
  'dns.operation': ['resolve', 'lookup', 'reverse'],
  'dns.type': ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT', 'CAA', 'NAPTR', 'OS'],
  'dns.resolver': ['os'],
  'dns.outcome': [
    'ok',
    'EK_DNS_CONFIG',
    'EK_DNS_NOT_FOUND',
    'EK_DNS_TEMPORARY',
    'EK_DNS_TIMEOUT',
    'EK_ABORTED',
    'EK_RESOURCE_CLOSED',
  ],
  method: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  direction: ['server.response', 'client.response'],
  'db.system.name': ['postgresql', 'mysql', 'mariadb', 'oracle', 'redis', 'etcd', 'mongodb'],
  'db.operation.name': [
    'query',
    'execute',
    'ping',
    'get',
    'set',
    'del',
    'increment',
    'publish',
    'subscribe',
    'put',
    'delete',
    'watch',
    'grantLease',
    'keepAlive',
    'revoke',
    'compareAndSwap',
    'findOne',
    'findMany',
    'insertOne',
    'updateOne',
    'deleteOne',
    'aggregate',
    'withTransaction',
  ],
  driver: ['postgresql', 'mysql', 'mariadb', 'oracle', 'redis', 'etcd', 'mongodb'],
  state: ['user', 'system'],
  exporter: ['jsonl', 'http', 'otlp'],
  reason: ['capacity', 'disabled', 'invalid', 'error'],
};
const units: Record<string, string> = {
  'arkenivajs.routing.events.dropped': '{event}',
  'arkenivajs.routing.events.exported': '{event}',
  'arkenivajs.routing.events.failed_exports': '{batch}',
  'arkenivajs.routing.requests': '{request}',
  'arkenivajs.routing.matches': '{operation}',
  'arkenivajs.routing.rejected': '{rejection}',
  'arkenivajs.routing.operation.duration': 's',
  'arkenivajs.routing.lookup.duration': 's',
  'arkenivajs.routing.authorization.duration': 's',
  'arkenivajs.routing.implementation.duration': 's',
  'arkenivajs.routing.upstream.duration': 's',
  'arkenivajs.routing.registry.duration': 's',
  'arkenivajs.graphql.requests': '{operation}',
  'arkenivajs.graphql.operation.duration': 's',
  'arkenivajs.graphql.operation.complexity': '1',
  'arkenivajs.graphql.field.duration': 's',
  'arkenivajs.graphql.loader.batch_size': '{item}',
  'arkenivajs.graphql.denied': '{rejection}',
  'arkenivajs.graphql.active_subscriptions': '{connection}',
  'arkenivajs.graphql.subscription.events': '{event}',
  'arkenivajs.graphql.subscription.queued': '{event}',
  'kafka.records.confirmed': '{message}',
  'kafka.publish.value.bytes': 'By',
  'kafka.publish.key.bytes': 'By',
  'kafka.publish.headers.bytes': 'By',
  'kafka.consume.value.bytes': 'By',
  'kafka.consume.key.bytes': 'By',
  'kafka.consume.headers.bytes': 'By',
  'kafka.delivery.duration.ms': 'ms',
  'kafka.handler.duration.ms': 'ms',
  'kafka.publish.inflight': '{message}',
  'kafka.consume.inflight': '{message}',
  'kafka.consumer.lag.records': '{message}',
  'kafka.events': '{event}',
  'kafka.diagnostics.failures': '{error}',
  'realtime.connections.active': '{connection}',
  'realtime.queue.bytes': 'By',
  'realtime.sent.bytes': 'By',
  'realtime.received.bytes': 'By',
  'realtime.disconnects': '{connection}',
  'magiclink.operations': '{operation}',
  'saml.operations': '{operation}',
  'spid.handshakes': '{handshake}',
  'spid.trust.failures': '{failure}',
  'cie.authentication.duration': 's',
  'cie.federation.checks': '{check}',
  'cie.failures': '{failure}',
  'scim.operations': '{operation}',
  'scim.operation.duration.ms': 'ms',
  'scim.operations.active': '{operation}',
  'scim.payload.json.bytes': 'By',
  'saml.operation.duration.ms': 'ms',
  'saml.operations.active': '{operation}',
  'magiclink.issued': '{credential}',
  'magiclink.consumed': '{credential}',
  'magiclink.expired': '{credential}',
  'magiclink.replays': '{credential}',
  'magiclink.operation.duration.ms': 'ms',
  'proxy.requests': '{request}',
  'proxy.request.duration.ms': 'ms',
  'proxy.request.bytes': 'By',
  'proxy.response.bytes': 'By',
  'proxy.requests.active': '{request}',
  'magiclink.operations.active': '{operation}',
  'magiclink.process.rss.bytes': 'By',
  'grpc.operations': '{operation}',
  'grpc.operation.duration.ms': 'ms',
  'grpc.payload.request.bytes': 'By',
  'grpc.payload.response.bytes': 'By',
  'grpc.operations.active': '{operation}',
  'grpc.process.rss.bytes': 'By',
  'soap.operations': '{operation}',
  'soap.faults': '{fault}',
  'soap.operation.duration.ms': 'ms',
  'soap.payload.request.bytes': 'By',
  'soap.payload.response.bytes': 'By',
  'soap.operations.active': '{operation}',
  'soap.process.rss.bytes': 'By',
  'json.operations': '{operation}',
  'json.rejections': '{operation}',
  'json.operation.duration.ms': 'ms',
  'json.input.bytes': 'By',
  'json.output.bytes': 'By',
  'json.worker.heap.used.bytes': 'By',
  'json.process.rss.bytes': 'By',
  'xml.operations': '{operation}',
  'xml.rejections': '{operation}',
  'xml.operation.duration.ms': 'ms',
  'xml.input.bytes': 'By',
  'xml.output.bytes': 'By',
  'xml.worker.heap.used.bytes': 'By',
  'xml.process.rss.bytes': 'By',
  'pdf.operation.duration.ms': 'ms',
  'sftp.operation.duration.ms': 'ms',
  'amqp.operation.duration.ms': 'ms',
  'amqp.events': '{event}',
  'amqp.publications': '{message}',
  'amqp.delivery.bytes': 'By',
  'amqp.publish.bytes': 'By',
  'amqp.publish.inflight': '{message}',
  'sftp.upload.bytes': 'By',
  'sftp.download.bytes': 'By',
  'sftp.command.output.bytes': 'By',
  'sftp.connections.active': '{connection}',
  'sftp.operations.active': '{operation}',
  'pdf.native.duration.ms': 'ms',
  'pdf.native.cpu.ms': 'ms',
  'pdf.input.bytes': 'By',
  'pdf.output.bytes': 'By',
  'pdf.worker.memory.sampled-peak.bytes': 'By',
  'pdf.pages.per.second': '{page}/s',
  'xlsx.operation.duration.ms': 'ms',
  'xlsx.first-row.duration.ms': 'ms',
  'xlsx.input.bytes': 'By',
  'xlsx.output.bytes': 'By',
  'xlsx.worker.memory.sampled-peak.bytes': 'By',
  'xlsx.cells': '{cell}',
  'xlsx.cells.per.second': '{cell}/s',
  'oauth.begin_authorization.duration': 'ms',
  'oauth.exchange_code.duration': 'ms',
  'oauth.client_credentials.duration': 'ms',
  'oauth.refresh.duration': 'ms',
  'oauth.revoke.duration': 'ms',
  'ldap.bind.duration.ms': 'ms',
  'ldap.operation.duration.ms': 'ms',
  'ldap.search.count': '{page}',
  'ldap.group.depth': '1',
  'ldap.timeouts': '{timeout}',
  'webhook.duration.ms': 'ms',
  'security.http.duration.ms': 'ms',
  'security.http.csrf.rejections': '{rejection}',
  'webhook.payload.bytes': 'By',
  'webhook.verification.failures': '{failure}',
  'webhook.delivery.attempts': '{attempt}',
  'upload.duration.ms': 'ms',
  'upload.request.bytes': 'By',
  'upload.files': '{file}',
  'upload.requests': '{request}',
  'upload.parts': '{part}',
  'upload.aborted.requests': '{request}',
  'mail.duration.ms': 'ms',
  'mail.attachment.bytes': 'By',
  'mail.accepted.recipients': '{recipient}',
  'mail.rejected.recipients': '{recipient}',
  'compression.duration.ms': 'ms',
  'compression.compressed.bytes': 'By',
  'compression.expanded.bytes': 'By',
  'compression.ratio': '1',
  'compression.process.cpu.ms': 'ms',
  'compression.process.rss.peak.bytes': 'By',
  'compression.expanded.bytes_per_second': 'By/s',
  'csv.operations': '{operation}',
  'csv.rows': '{row}',
  'csv.input.bytes': 'By',
  'csv.output.bytes': 'By',
  'csv.errors': '{error}',
  'csv.duration.ms': 'ms',
  'csv.process.rss.peak.bytes': 'By',
  'codes.duration.ms': 'ms',
  'codes.output.bytes': 'By',
  'codes.image.pixels': '{pixel}',
  'arkenivajs.socket.connections.accepted': '{connection}',
  'arkenivajs.socket.connections.rejected': '{connection}',
  'arkenivajs.socket.connections.closed': '{connection}',
  'arkenivajs.socket.connections.active': '{connection}',
  'arkenivajs.socket.payload.received': 'By',
  'arkenivajs.socket.payload.sent': 'By',
  'arkenivajs.socket.udp.received': '{datagram}',
  'arkenivajs.socket.udp.sent': '{datagram}',
  'arkenivajs.socket.udp.dropped': '{datagram}',
  'arkenivajs.socket.udp.send_errors': '{error}',
  'arkenivajs.socket.errors': '{error}',
  'arkenivajs.socket.tls.handshake.errors': '{error}',
  'arkenivajs.socket.operation.duration': 's',
  'arkenivajs.socket.tls.handshake.duration': 's',
  'arkenivajs.socket.queue.pending_bytes': 'By',
  'arkenivajs.socket.observation.dropped': '{observation}',
  'socket.payload.bytes': 'By',
  'socket.pending.bytes': 'By',
  'socket.active.connections': '{connection}',
  'socket.handler.duration.ms': 'ms',
  'socket.handshake.duration.ms': 'ms',
  'socket.observation.dropped': '{observation}',
  'dns.duration.ms': 'ms',
  'dns.response.records': '{record}',
  'dns.inflight': '{query}',
  'dns.observation.dropped': '{observation}',
  'password.hash.duration': 'ms',
  'password.verify.duration': 'ms',
  'password.create_reset.duration': 'ms',
  'password.consume_reset.duration': 'ms',
  'sessions.create.duration': 'ms',
  'sessions.validate.duration': 'ms',
  'sessions.renew.duration': 'ms',
  'sessions.revoke.duration': 'ms',
  'sessions.revoke_all.duration': 'ms',
  'apikey.issue.duration': 'ms',
  'apikey.verify.duration': 'ms',
  'apikey.rotate.duration': 'ms',
  'apikey.revoke.duration': 'ms',
  'apikey.list.duration': 'ms',
  'x509.validation.duration_ms': 'ms',
  'mtls.verification.duration_ms': 'ms',
  'x509.trust_roots.expiring': '{certificate}',
  'http.server.active_requests': '{request}',
  'arkenivajs.http.connections.active': '{connection}',
  'arkenivajs.http.tls.handshakes': '{handshake}',
  'arkenivajs.http.tls.handshake.errors': '{error}',
  'arkenivajs.meter.events.enqueued': '{event}',
  'arkenivajs.meter.events.exported': '{event}',
  'arkenivajs.meter.events.dropped': '{event}',
  'arkenivajs.meter.export.failures': '{failure}',
  'arkenivajs.meter.queue.depth': '{event}',
  'http.server.request.duration': 's',
  'http.client.request.duration': 's',
  'db.client.operation.duration': 's',
  'cache.get.duration': 's',
  'cache.set.duration': 's',
  'cache.delete.duration': 's',
  'health.ready.duration': 's',
  'messaging.publish.duration': 's',
  'messaging.subscribe.duration': 's',
  'messaging.health.duration': 's',
  'messaging.process.duration': 's',
  'arkenivajs.db.pool.acquire.duration': 's',
  'arkenivajs.db.pool.active': '{connection}',
  'arkenivajs.db.pool.idle': '{connection}',
  'arkenivajs.process.cpu.time': 's',
  'arkenivajs.process.memory.rss': 'By',
  'arkenivajs.runtime.event_loop.delay': 's',
  'arkenivajs.runtime.event_loop.utilization': '1',
  'arkenivajs.runtime.gc.duration': 's',
  'arkenivajs.http.body.bytes': 'By',
  'arkenivajs.operation.duration': 's',
};
/** Explicit histogram boundaries, in seconds, cover sub-millisecond work through long operations. */
export const DURATION_BUCKETS_SECONDS: readonly number[] = Object.freeze([
  0.0001, 0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30,
]);

/** EK-OTEL-001: bounded SDK metrics and sampled spans with instance-local async context. */
export function createTelemetry(input: TelemetryOptions): ManagedTelemetry {
  const options = freezeData(copyData(input));
  const mode = options?.mode ?? 'standard';
  const ratio = options?.samplingRatio ?? (mode === 'detailed' ? 1 : mode === 'standard' ? 0.1 : 0);
  const timeout = options?.exportTimeoutMs ?? 5000,
    interval = options?.exportIntervalMs ?? 10_000;
  const queueCapacity = options?.spanQueueCapacity ?? 2048,
    maxActive = options?.maxActiveSpans ?? 2048;
  const maxInstruments = options?.maxInstruments ?? 64,
    maxSeries = options?.maxSeriesPerInstrument ?? 128;
  if (
    Array.isArray(options) ||
    !options?.service ||
    typeof options.service.name !== 'string' ||
    !/^[a-z][a-z0-9-]{0,62}(?![\s\S])/.test(options.service.name) ||
    typeof options.service.version !== 'string' ||
    !new RegExp(SEMVER_PATTERN).test(options.service.version) ||
    !['development', 'test', 'production'].includes(options.service.environment) ||
    !['off', 'minimal', 'standard', 'detailed'].includes(mode) ||
    !Number.isFinite(ratio) ||
    ratio < 0 ||
    ratio > 1 ||
    !positive(timeout) ||
    timeout > 60_000 ||
    !positive(interval) ||
    interval < timeout ||
    interval > 3_600_000 ||
    !positive(queueCapacity) ||
    queueCapacity > 100_000 ||
    !positive(maxActive) ||
    maxActive > 100_000 ||
    !positive(maxInstruments) ||
    maxInstruments > 1024 ||
    !positive(maxSeries) ||
    maxSeries > 4096 ||
    (options.allowInsecureLoopback !== undefined &&
      typeof options.allowInsecureLoopback !== 'boolean')
  )
    throw invalid('Invalid telemetry policy');
  const scalar = (value: unknown, key: string): value is TelemetryAttributeValue =>
    typeof value === 'boolean' ||
    (typeof value === 'number' && Number.isFinite(value)) ||
    (typeof value === 'string' &&
      value.length > 0 &&
      value.length <= (key === 'kafka.topic' ? 249 : 128) &&
      !/[\r\n]/.test(value));
  const allowed = new Map<string, ReadonlySet<TelemetryAttributeValue>>();
  for (const [key, values] of Object.entries(options.labelValues ?? {})) {
    if (
      !labels.has(key) ||
      socketLabels.has(key) ||
      httpTransportLabels.has(key) ||
      key.startsWith('routing.') ||
      key.startsWith('spid.') ||
      key.startsWith('cie.') ||
      key.startsWith('csv.') ||
      !Array.isArray(values) ||
      !values.length ||
      values.length > 128 ||
      values.some((v) => !scalar(v, key))
    )
      throw invalid('Invalid telemetry label policy');
    allowed.set(key, new Set(values));
  }
  const resource: Record<string, TelemetryAttributeValue> = {
    'service.name': options.service.name,
    'service.version': options.service.version,
    'deployment.environment.name': options.service.environment,
    'process.pid': process.pid,
    'service.instance.id': options.instanceId ?? randomUUID(),
  };
  for (const [key, value] of Object.entries(options.workload ?? {})) {
    if (
      !['namespace', 'pod', 'container', 'node'].includes(key) ||
      typeof value !== 'string' ||
      !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}(?![\s\S])/.test(value)
    )
      throw invalid('Invalid trusted workload metadata');
    resource[`k8s.${key}.name`] = value;
  }
  if (
    typeof resource['service.instance.id'] !== 'string' ||
    !/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}(?![\s\S])/.test(resource['service.instance.id'])
  )
    throw invalid('Invalid service instance identifier');
  const resourceView = Object.freeze(resource);
  let endpoint: URL | undefined;
  if (mode !== 'off') {
    try {
      endpoint = new URL(options.endpoint ?? '');
      if (
        endpoint.username ||
        endpoint.password ||
        endpoint.hash ||
        endpoint.search ||
        endpoint.pathname !== '/' ||
        (endpoint.protocol !== 'https:' &&
          !(
            options.allowInsecureLoopback &&
            options.service.environment !== 'production' &&
            endpoint.protocol === 'http:' &&
            ['127.0.0.1', '[::1]'].includes(endpoint.hostname)
          ))
      )
        throw invalid('Telemetry export requires a trusted HTTPS origin');
    } catch (cause) {
      throw new KitError({
        code: 'EK_CONFIG_INVALID',
        message: 'Invalid telemetry endpoint',
        cause,
      });
    }
  }
  const storage = new AsyncLocalStorage<Context>(),
    propagator = new W3CTraceContextPropagator();
  const counters = {
    spansStarted: 0,
    spansEnded: 0,
    droppedSpans: 0,
    pendingSpans: 0,
    exportFailures: 0,
    droppedMetrics: 0,
  };
  const active = new Set<Span>();
  let closed = false,
    closing: Promise<void> | undefined;
  let traces: TracerProvider | undefined, metrics: MeterProvider | undefined;
  if (endpoint) {
    const common = { timeoutMillis: timeout, concurrencyLimit: 1 };
    const metricExporter = new OTLPMetricExporter({
      ...common,
      url: new URL('/v1/metrics', endpoint).href,
    });
    const observedMetricExporter: PushMetricExporter = {
      export(data, done) {
        metricExporter.export(data, (result) => {
          if (result.code !== ExportResultCode.SUCCESS) counters.exportFailures++;
          done(result);
        });
      },
      forceFlush: () => metricExporter.forceFlush(),
      shutdown: () => metricExporter.shutdown(),
      selectAggregationTemporality: (type) => metricExporter.selectAggregationTemporality(type),
    };
    metrics = new MeterProvider({
      resource: resourceFromAttributes(resource),
      readers: [
        new PeriodicExportingMetricReader({
          exporter: observedMetricExporter,
          exportIntervalMillis: interval,
          exportTimeoutMillis: timeout,
          cardinalityLimits: { default: maxSeries },
          maxExportBatchSize: 512,
        }),
      ],
      views: [
        {
          instrumentType: InstrumentType.HISTOGRAM,
          instrumentUnit: 's',
          aggregation: {
            type: AggregationType.EXPLICIT_BUCKET_HISTOGRAM,
            options: { boundaries: [...DURATION_BUCKETS_SECONDS] },
          },
          aggregationCardinalityLimit: maxSeries,
        },
      ],
    });
    if (mode === 'standard' || mode === 'detailed') {
      const exporter = new OTLPTraceExporter({
        ...common,
        url: new URL('/v1/traces', endpoint).href,
      });
      let pendingTraceExports = Promise.resolve();
      const observed = {
        export(spans, done) {
          const deadline = performance.now() + timeout;
          const finish: Parameters<SpanExporter['export']>[1] = (result) => {
            counters.pendingSpans = Math.max(0, counters.pendingSpans - spans.length);
            if (result.code !== ExportResultCode.SUCCESS) counters.exportFailures++;
            done(result);
          };
          // Pending spans bound these batches together with the SDK's existing queue.
          pendingTraceExports = pendingTraceExports
            .then(async () => {
              // The native callback may precede release of its transport slot.
              await exporter.forceFlush();
              if (performance.now() >= deadline)
                throw new KitError({
                  code: 'EK_TIMEOUT',
                  message: 'Telemetry trace export queue deadline expired',
                });
              await new Promise<void>((resolve) => {
                exporter.export(spans, (result) => {
                  finish(result);
                  resolve();
                });
              });
            })
            .catch((cause: unknown) => {
              finish({
                code: ExportResultCode.FAILED,
                error:
                  cause instanceof Error
                    ? cause
                    : new Error('Telemetry trace export failed', { cause }),
              });
            });
        },
        async shutdown() {
          try {
            await pendingTraceExports;
          } finally {
            await exporter.shutdown();
          }
        },
        async forceFlush() {
          await pendingTraceExports;
          await exporter.forceFlush();
        },
      } satisfies SpanExporter;
      const batch = new BatchSpanProcessor({
        exporter: observed,
        maxQueueSize: queueCapacity,
        maxExportBatchSize: Math.min(512, queueCapacity),
        scheduledDelayMillis: Math.max(100, Math.min(interval, 5000)),
        exportTimeoutMillis: timeout,
      });
      const processor: SpanProcessor = {
        onStart: (span, parent) => batch.onStart(span, parent),
        onEnd(span) {
          if (!(span.spanContext().traceFlags & 1)) return;
          if (counters.pendingSpans >= queueCapacity) {
            counters.droppedSpans++;
            return;
          }
          counters.pendingSpans++;
          batch.onEnd(span);
        },
        async forceFlush() {
          await batch.forceFlush();
          // Include batches already handed off by automatic SDK exports.
          await observed.forceFlush();
        },
        async shutdown() {
          try {
            await batch.shutdown();
          } finally {
            await exporter.shutdown();
          }
        },
      };
      traces = new TracerProvider({
        resource: resourceFromAttributes(resource),
        spanProcessors: [processor],
        sampler: new ParentBasedSampler({ root: new TraceIdRatioBasedSampler(ratio) }),
        spanLimits: {
          attributeCountLimit: 16,
          attributeValueLengthLimit: 128,
          eventCountLimit: 0,
          linkCountLimit: 0,
        },
      });
    }
  }
  const meter = metrics?.getMeter('@arkenivajs/telemetry', '0.1.0');
  const tracer = traces?.getTracer('@arkenivajs/telemetry', '0.1.0');
  const instruments = new Map<
    string,
    {
      kind: 'counter' | 'histogram' | 'gauge';
      value: Counter | Histogram | Gauge;
      series: Set<string>;
      lastValues: Map<string, number>;
    }
  >();
  const operations = new Set<string>();
  const open = () => {
    if (closed) throw new KitError({ code: 'EK_RESOURCE_CLOSED', message: 'Telemetry is closed' });
  };
  const attrs = (
    values: TelemetryAttributes = {},
    scope: 'general' | 'routingTrace' | 'socketMetric' | 'httpServer' = 'general',
  ): Record<string, TelemetryAttributeValue> => {
    if (!values || typeof values !== 'object' || types.isProxy(values) || Array.isArray(values))
      throw invalid('Telemetry labels must be a record');
    const result = copyData(values),
      keys = Object.keys(result);
    if (keys.length > 8) throw invalid('Too many telemetry labels');
    for (const [key, value] of Object.entries(result)) {
      // Routing identities are private trace evidence, never metric dimensions or
      // configurable label catalogs. The fixed allowlist excludes URLs and input.
      if (
        scope === 'routingTrace' &&
        ['tenant.id', 'routing.operation', 'routing.implementation', 'routing.revision'].includes(
          key,
        )
      ) {
        if (
          typeof value !== 'string' ||
          !value.length ||
          Buffer.byteLength(value) > 256 ||
          [...value].some(
            (character) => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127,
          )
        )
          throw invalid('Invalid private routing trace attribute');
        continue;
      }
      if (scope === 'routingTrace' && key === 'routing.activation_generation') {
        if (!Number.isSafeInteger(value) || (value as number) < 1)
          throw invalid('Invalid routing activation trace attribute');
        continue;
      }
      const valid =
        labels.has(key) &&
        socketLabels.has(key) === (scope === 'socketMetric') &&
        (scope === 'httpServer' || !httpTransportLabels.has(key)) &&
        scalar(value, key) &&
        (allowed.get(key)?.has(value) ??
          fixed[key]?.includes(value) ??
          (key === 'kafka.partition'
            ? typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= 1023
            : key === 'status_code'
              ? typeof value === 'number' && Number.isInteger(value) && value >= 100 && value <= 599
              : key === 'operation'
                ? operations.has(String(value))
                : key === 'service'
                  ? value === options.service.name
                  : false));
      if (!valid) throw invalid('Telemetry label is not permitted');
    }
    return result;
  };
  const instrument = (
    kind: 'counter' | 'histogram' | 'gauge',
    name: string,
    attributes: Record<string, TelemetryAttributeValue>,
  ) => {
    if (typeof name !== 'string' || !namePattern.test(name))
      throw invalid('Invalid telemetry instrument name');
    let entry = instruments.get(name);
    if (entry && entry.kind !== kind) throw invalid('Telemetry instrument kind cannot change');
    const key = JSON.stringify(
      Object.entries(attributes).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
    );
    if (entry && !entry.series.has(key) && entry.series.size >= maxSeries)
      throw invalid('Telemetry cardinality limit reached');
    if (!entry) {
      if (instruments.size >= maxInstruments) throw invalid('Telemetry instrument limit reached');
      const config = {
        unit: Object.hasOwn(units, name) ? units[name]! : kind === 'counter' ? '{operation}' : '1',
      };
      const value =
        kind === 'counter'
          ? meter!.createCounter(name, config)
          : kind === 'histogram'
            ? meter!.createHistogram(name, config)
            : name === 'http.server.active_requests'
              ? meter!.createUpDownCounter(name, config)
              : meter!.createGauge(name, config);
      entry = { kind, value, series: new Set(), lastValues: new Map() };
      instruments.set(name, entry);
    }
    entry.series.add(key);
    return entry;
  };
  const sample = (
    kind: 'counter' | 'histogram' | 'gauge',
    name: string,
    value: number,
    attributes: TelemetryAttributes = {},
  ) => {
    open();
    if (!meter) return;
    if (name === 'http.server.active_requests' && kind !== 'gauge')
      throw invalid('Active request state requires setGauge');
    if (
      !Number.isFinite(value) ||
      ((kind === 'counter' || name === 'http.server.active_requests') && value < 0)
    )
      throw invalid('Invalid telemetry sample');
    const fields = attrs(
      attributes,
      typeof name === 'string' && name.startsWith('arkenivajs.socket.')
        ? 'socketMetric'
        : typeof name === 'string' &&
            (name.startsWith('http.server.') || name.startsWith('arkenivajs.http.'))
          ? 'httpServer'
          : 'general',
    );
    const entry = instrument(kind, name, fields);
    if (kind === 'gauge' && name === 'http.server.active_requests') {
      const key = JSON.stringify(
        Object.entries(fields).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
      );
      (entry.value as Counter).add(value - (entry.lastValues.get(key) ?? 0), fields);
      entry.lastValues.set(key, value);
    } else if (kind === 'counter') (entry.value as Counter).add(value, fields);
    else (entry.value as Histogram | Gauge).record(value, fields);
  };
  const span = async <T>(
    name: string,
    work: () => Promise<T> | T,
    parameters: MeasureOptions = {},
  ): Promise<T> => {
    open();
    if (typeof work !== 'function') throw invalid('Telemetry work must be a function');
    if (!tracer) return work();
    if (typeof name !== 'string' || !namePattern.test(name))
      throw invalid('Invalid telemetry operation name');
    const fields = attrs(
      ownField<TelemetryAttributes>(parameters, 'attributes'),
      name === 'tenant.routing.operation'
        ? 'routingTrace'
        : name === 'http.server.request'
          ? 'httpServer'
          : 'general',
    );
    if (active.size >= maxActive) {
      counters.droppedSpans++;
      return work();
    }
    const parent = storage.getStore() ?? globalContext.active();
    const kind =
      name === 'http.server.request'
        ? SpanKind.SERVER
        : ['http.client.request', 'db.client.operation'].includes(name)
          ? SpanKind.CLIENT
          : SpanKind.INTERNAL;
    const current = tracer.startSpan(name, { attributes: fields, kind }, parent);
    active.add(current);
    counters.spansStarted++;
    return storage.run(trace.setSpan(parent, current), async () => {
      try {
        return await work();
      } catch (error) {
        current.setStatus({ code: SpanStatusCode.ERROR });
        current.setAttribute('error.type', error instanceof KitError ? error.code : 'EK_INTERNAL');
        throw error;
      } finally {
        if (active.delete(current)) {
          current.end();
          counters.spansEnded++;
        }
      }
    });
  };
  const api: ManagedTelemetry = {
    withoutScope(work) {
      open();
      if (typeof work !== 'function') throw invalid('Trace scope requires a callback');
      return storage.exit(() => globalContext.with(ROOT_CONTEXT, work));
    },
    withSpan: span,
    async measure(name, work, parameters = {}) {
      open();
      if (typeof work !== 'function') throw invalid('Telemetry work must be a function');
      if (mode === 'off') return work();
      if (typeof name !== 'string' || !namePattern.test(name))
        throw invalid('Invalid telemetry operation name');
      const fields = attrs(ownField<TelemetryAttributes>(parameters, 'attributes'));
      if (!operations.has(name) && operations.size < maxSeries) operations.add(name);
      const began = performance.now();
      try {
        return await span(name, work, parameters);
      } finally {
        if (!closed)
          try {
            sample(
              'histogram',
              'arkenivajs.operation.duration',
              (performance.now() - began) / 1000,
              { ...fields, operation: name },
            );
          } catch {
            counters.droppedMetrics++;
          }
      }
    },
    addCounter: (name, value, fields) => sample('counter', name, value, fields),
    recordHistogram: (name, value, fields) => sample('histogram', name, value, fields),
    setGauge: (name, value, fields) => sample('gauge', name, value, fields),
    async flush(request: OperationOptions = {}) {
      open();
      const requested = deadlineOptions(request, timeout);
      const failed = counters.exportFailures;
      // Keep the adapter deadline authoritative instead of racing SDK timeout errors.
      const sdkTimeout = Math.min(2_147_483_647, Math.max(timeout, requested.timeoutMs) + 1000);
      try {
        await within(async () => {
          await Promise.all([
            traces?.forceFlush({ timeoutMillis: sdkTimeout }),
            metrics?.forceFlush({ timeoutMillis: sdkTimeout }),
          ]);
        }, requested);
      } catch (cause) {
        if (cause instanceof KitError) throw cause;
        throw new KitError({
          code: 'EK_BACKEND_UNAVAILABLE',
          message: 'Telemetry export failed',
          cause,
        });
      }
      if (counters.exportFailures !== failed)
        throw new KitError({ code: 'EK_BACKEND_UNAVAILABLE', message: 'Telemetry export failed' });
    },
    withRemoteContext(headers, work) {
      open();
      const traceparent = ownField<unknown>(headers, 'traceparent'),
        tracestate = ownField<unknown>(headers, 'tracestate');
      if (
        [traceparent, tracestate].some((value) => value !== undefined && typeof value !== 'string')
      )
        throw invalid('Trace context fields must be strings');
      const carrier = { traceparent, tracestate };
      if (typeof work !== 'function') throw invalid('Trace context work must be a function');
      // Baggage and caller identity headers are deliberately absent from the carrier.
      return storage.run(propagator.extract(ROOT_CONTEXT, carrier, defaultTextMapGetter), work);
    },
    traceHeaders() {
      open();
      const output: Record<string, string> = {};
      propagator.inject(storage.getStore() ?? globalContext.active(), output, defaultTextMapSetter);
      return Object.freeze(output);
    },
    currentTraceId() {
      open();
      return trace.getSpanContext(storage.getStore() ?? globalContext.active())?.traceId;
    },
    resource: () => resourceView,
    status: () =>
      Object.freeze({ mode, metrics: !!metrics, tracing: !!traces, globalProvider: false }),
    stats: () =>
      Object.freeze({
        ...counters,
        activeSpans: active.size,
        instruments: instruments.size,
        metricSeries: [...instruments.values()].reduce(
          (total, entry) => total + entry.series.size,
          0,
        ),
      }),
    native() {
      open();
      return Object.freeze({ traces, metrics });
    },
    close(request: OperationOptions = {}) {
      if (closing) return closing;
      let requested: ReturnType<typeof deadlineOptions>;
      try {
        requested = deadlineOptions(request, timeout);
      } catch (error) {
        return Promise.reject(error);
      }
      closed = true;
      for (const current of active) {
        current.setStatus({ code: SpanStatusCode.ERROR });
        current.end();
        counters.spansEnded++;
      }
      active.clear();
      storage.disable();
      const shutdown = Promise.allSettled([
        traces?.shutdown(),
        metrics?.shutdown({ timeoutMillis: requested.timeoutMs }),
      ]);
      closing = within(async () => {
        const results = await shutdown;
        if (results.some((result) => result.status === 'rejected'))
          throw new KitError({
            code: 'EK_BACKEND_UNAVAILABLE',
            message: 'Telemetry shutdown failed',
          });
      }, requested);
      return closing;
    },
  };
  return Object.freeze(api);
}
/** Root service/mode policy cannot be overridden by adapter options. */
export type TelemetryPluginOptions = Omit<TelemetryOptions, 'service' | 'mode' | 'samplingRatio'>;
/** Install one explicitly configured SDK per application without global registration. */
export function telemetryPlugin(options: TelemetryPluginOptions = {}): Plugin {
  const services = new WeakMap<object, ManagedTelemetry>();
  return {
    id: 'telemetry',
    version: '0.1.0',
    capabilities: new Set(['telemetry']),
    dependencies: ['logging'],
    init(context) {
      const pools = Object.keys(context.options.databases ?? {});
      const telemetry = createTelemetry({
        ...options,
        ...(pools.length
          ? {
              labelValues: {
                ...options.labelValues,
                pool: [...new Set([...(options.labelValues?.pool ?? []), ...pools])],
              },
            }
          : {}),
        service: context.options.service,
        ...(context.options.telemetry ?? { mode: 'off' }),
      });
      try {
        context.provide(COMPONENTS.telemetry, telemetry);
        services.set(context, telemetry);
      } catch (error) {
        void telemetry.close().catch(() => undefined);
        throw error;
      }
    },
    async close(context) {
      await services
        .get(context)
        ?.close({ signal: context.require<AbortSignal>(APPLICATION_SIGNAL) });
      services.delete(context);
    },
  };
}
