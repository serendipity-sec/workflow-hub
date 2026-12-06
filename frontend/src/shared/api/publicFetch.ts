import { createPublicApiClient } from './client';

/** The shared call for the public pages: no login, no token. */
export const publicFetch = createPublicApiClient();
