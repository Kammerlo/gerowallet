import type { PurposeInfo } from '@/services/cip9001/encryptionKeys';

/**
 * The static half of the `viewing` purpose as the CIP-113 notes use it: the algorithms it allows and the name its
 * consent shows. Kept free of the scoping code (viewingPurpose.ts), so the dashboard can show it without loading the
 * sign gate.
 */
export const viewingPurposeInfo: PurposeInfo = {
  algorithms: ['jubjub'],
  consentName: 'confidential token amounts (CIP-113 notes)',
};
