/**
 * The static half of encryptionKeyPurposes.ts (algorithms and consent names per purpose), for pages that only show
 * grants, such as the dashboard's Connected dApps tab: it loads no scoping or signing code.
 */
import { VIEWING_PURPOSE, type PurposeInfo } from '@/services/cip9001/encryptionKeys';
import { viewingPurposeInfo } from '@/services/cip9002/viewingPurposeInfo';

export const PURPOSE_INFO: Readonly<Record<string, PurposeInfo>> = { [VIEWING_PURPOSE]: viewingPurposeInfo };
