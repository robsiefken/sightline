import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadVars } from './config';
import worker from './index';
import { migrateDatabase, openLocalDatabase, type LocalDatabase } from './sqlite';
import type { Env } from './types';

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = process.env.SIGHTLINE_DATA_DIR || path.resolve(process.cwd(), 'data');
const MIGRATIONS_DIR = path.join(MODULE_DIR, 'migrations');
const SYNC_INTERVAL_MS = 15 * 60 * 1000;

export interface SharedContactsRuntime {
  database: LocalDatabase;
  env: Env;
  worker: typeof worker;
}

export function createSharedContactsRuntime(): SharedContactsRuntime {
  const database = openLocalDatabase(path.join(DATA_DIR, 'shared-contacts.sqlite'));
  try {
    migrateDatabase(database, MIGRATIONS_DIR);
  } catch (error) {
    database.close();
    throw error;
  }
  const env = {
    ...loadVars(),
    DB: database,
    ASSETS: {
      async fetch(): Promise<Response> {
        return new Response('Not found.', { status: 404 });
      },
    },
  } as unknown as Env;
  return { database, env, worker };
}

export const sharedContacts = createSharedContactsRuntime();

/** Run the shared contacts scheduled sync on the same 15-minute timer as the original app. */
export function startSharedContactsScheduler(): NodeJS.Timeout {
  const timer = setInterval(() => {
    void sharedContacts.worker.scheduled(sharedContacts.env);
  }, SYNC_INTERVAL_MS);
  timer.unref();
  return timer;
}
