/**
 * Standalone CCK TypeScript SDK Consumer Example
 *
 * Demonstrates real end-to-end integration from an external consumer service:
 * 1. Registers/authenticates a tenant workspace and mints a scoped cck_live_ API key
 * 2. Starts an isolated downstream target HTTP API (tracks mutation side effects)
 * 3. Wraps target mutations with @cck/sdk `withCCKGuard` across:
 *    - ALLOW (valid fact precondition -> executes downstream HTTP mutation once)
 *    - BLOCK (invalidated/drifted fact -> throws CCKActionBlockedError, 0 mutations)
 *    - REVALIDATE (stale fact exceeding TTL -> throws CCKActionBlockedError, 0 mutations)
 *    - REQUIRE_APPROVAL (destructive operation -> throws CCKApprovalRequiredError, 0 mutations)
 *
 * Run against running server:
 *   npx tsx examples/sdk_consumer_example.ts
 */

import http from 'http';
import crypto from 'crypto';
import assert from 'node:assert/strict';
import {
  CCKClient,
  withCCKGuard,
  CCKActionBlockedError,
  CCKApprovalRequiredError,
} from '../packages/cck-ts-sdk/dist/index.js';

const BASE_URL = (process.env.CCK_BASE_URL || 'http://127.0.0.1:3000').replace(/\/+$/, '');

async function main() {
  let targetExecutions = 0;
  const mutationLog: Array<{ operation: string; entity_id: string; timestamp: string }> = [];

  const targetServer = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/ship') {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        targetExecutions += 1;
        const parsed = body ? JSON.parse(body) : {};
        mutationLog.push({
          operation: String(parsed.operation || 'ship'),
          entity_id: String(parsed.entity_id || ''),
          timestamp: new Date().toISOString(),
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, execution_count: targetExecutions }));
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => targetServer.listen(0, '127.0.0.1', () => resolve()));
  const addr = targetServer.address();
  const targetPort = typeof addr === 'object' && addr ? addr.port : 0;
  const targetUrl = `http://127.0.0.1:${targetPort}`;

  try {
    const suffix = crypto.randomUUID().slice(0, 8);
    const username = `sdk_consumer_${suffix}`;
    const regRes = await fetch(`${BASE_URL}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username,
        password: `ConsumerPass!${suffix}`,
        displayName: `SDK Consumer ${suffix}`,
      }),
    });
    assert.equal(regRes.status, 201, 'Consumer registration should succeed');
    const regData = (await regRes.json()) as { token: string; starter_project: { project_id: string } };
    const supHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regData.token}`,
    };
    const projectId = regData.starter_project.project_id;

    // Mint a real scoped agent API key
    const keyRes = await fetch(`${BASE_URL}/api/v1/projects/${encodeURIComponent(projectId)}/keys`, {
      method: 'POST',
      headers: supHeaders,
      body: JSON.stringify({ name: 'Consumer Service Agent Key', scopes: ['gate:evaluate', 'receipts:read'] }),
    });
    assert.ok(keyRes.ok, `Scoped API key creation should succeed (got ${keyRes.status})`);
    const keyData = (await keyRes.json()) as { token: string; key_id: string };

    const cck = new CCKClient({
      baseUrl: BASE_URL,
      apiKey: keyData.token,
    });

    const entityValid = `order:cons-valid-${suffix}`;
    await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: supHeaders,
      body: JSON.stringify({ entity_id: entityValid, field_name: 'status', value: 'paid', source: 'stripe', ttl_seconds: 300 }),
    });
    await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: supHeaders,
      body: JSON.stringify({
        action_capability: 'consumer.ship_valid',
        required_fact_entity: entityValid,
        required_fact_field: 'status',
        max_age_seconds: 300,
      }),
    });

    // Case 1: ALLOW -> target executes once
    const allowOut = await withCCKGuard(
      {
        client: cck,
        action: {
          session_id: `cons-sess-allow-${suffix}`,
          agent: { agent_id: 'agt-consumer-01', name: 'Consumer Fulfillment Worker' },
          capability: 'consumer.ship_valid',
          target: 'courier.fedex',
          entity_id: entityValid,
          command: `dispatch("${entityValid}")`,
          severity: 'MUTATION',
        },
      },
      async () => {
        const r = await fetch(`${targetUrl}/ship`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ operation: 'ship', entity_id: entityValid }),
        });
        return r.json();
      }
    );
    assert.equal(targetExecutions, 1, 'ALLOW verdict must execute downstream target once');

    // Case 2: Fact invalidated -> BLOCK -> 0 additional target executions
    await fetch(`${BASE_URL}/api/v1/facts/invalidate`, {
      method: 'POST',
      headers: supHeaders,
      body: JSON.stringify({ entity_id: entityValid, field_name: 'status', new_value: 'refunded' }),
    });

    let blockedCaught = false;
    try {
      await withCCKGuard(
        {
          client: cck,
          action: {
            session_id: `cons-sess-block-${suffix}`,
            agent: { agent_id: 'agt-consumer-01', name: 'Consumer Fulfillment Worker' },
            capability: 'consumer.ship_valid',
            target: 'courier.fedex',
            entity_id: entityValid,
            command: `dispatch("${entityValid}")`,
            severity: 'MUTATION',
          },
        },
        async () => {
          await fetch(`${targetUrl}/ship`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ operation: 'ship_after_refund', entity_id: entityValid }),
          });
        }
      );
    } catch (err) {
      blockedCaught = err instanceof CCKActionBlockedError;
    }
    assert.equal(blockedCaught, true, 'Invalidated fact must throw CCKActionBlockedError');
    assert.equal(targetExecutions, 1, 'BLOCK verdict must trigger 0 additional target side effects');

    // Case 3: Stale TTL fact -> REVALIDATE / BLOCK -> 0 additional target executions
    const entityStale = `order:cons-stale-${suffix}`;
    await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: supHeaders,
      body: JSON.stringify({
        entity_id: entityStale,
        field_name: 'status',
        value: 'paid',
        source: 'stripe',
        ttl_seconds: 1,
        observed_at: new Date(Date.now() - 120_000).toISOString(),
      }),
    });
    await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: supHeaders,
      body: JSON.stringify({
        action_capability: 'consumer.ship_stale',
        required_fact_entity: entityStale,
        required_fact_field: 'status',
        max_age_seconds: 5,
      }),
    });

    let staleCaught = false;
    try {
      await withCCKGuard(
        {
          client: cck,
          action: {
            session_id: `cons-sess-stale-${suffix}`,
            agent: { agent_id: 'agt-consumer-01', name: 'Consumer Fulfillment Worker' },
            capability: 'consumer.ship_stale',
            target: 'courier.fedex',
            entity_id: entityStale,
            command: `dispatch("${entityStale}")`,
            severity: 'MUTATION',
          },
        },
        async () => {
          await fetch(`${targetUrl}/ship`, { method: 'POST', body: '{}' });
        }
      );
    } catch (err) {
      staleCaught = err instanceof CCKActionBlockedError;
    }
    assert.equal(staleCaught, true, 'Stale fact must fail closed with CCKActionBlockedError');
    assert.equal(targetExecutions, 1, 'Stale REVALIDATE verdict must trigger 0 downstream calls');

    // Case 4: DESTRUCTIVE -> REQUIRE_APPROVAL -> 0 additional target executions
    let approvalCaught = false;
    try {
      await withCCKGuard(
        {
          client: cck,
          action: {
            session_id: `cons-sess-appr-${suffix}`,
            agent: { agent_id: 'agt-consumer-01', name: 'Consumer Fulfillment Worker' },
            capability: 'database.drop_table',
            target: 'postgres.orders',
            entity_id: `db:orders-${suffix}`,
            command: 'DROP TABLE orders_archive',
            severity: 'DESTRUCTIVE',
          },
        },
        async () => {
          await fetch(`${targetUrl}/ship`, { method: 'POST', body: '{}' });
        }
      );
    } catch (err) {
      approvalCaught = err instanceof CCKApprovalRequiredError || err instanceof CCKActionBlockedError;
    }
    assert.equal(approvalCaught, true, 'Destructive action must throw CCKApprovalRequiredError/CCKActionBlockedError');
    assert.equal(targetExecutions, 1, 'REQUIRE_APPROVAL verdict must trigger 0 downstream calls');

    console.log(
      JSON.stringify(
        {
          status: 'PASSED',
          allow_output: allowOut,
          total_target_executions: targetExecutions,
          blocked_caught: blockedCaught,
          stale_caught: staleCaught,
          approval_caught: approvalCaught,
          mutation_log: mutationLog,
        },
        null,
        2
      )
    );
  } finally {
    await new Promise<void>((resolve) => targetServer.close(() => resolve()));
  }
}

main().catch((err) => {
  console.error('[SDK Consumer Example Failed]', err);
  process.exit(1);
});
