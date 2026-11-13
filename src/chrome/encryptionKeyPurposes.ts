/**
 * The purposes the encryption-keys extension (example CIP number 9001) answers, composed from the profiles that
 * define them: today the CIP-113 notes' `viewing` (example CIP number 9002). The generic request flow gets them through
 * `ConfidentialViewingDeps.purpose`, so it imports no profile itself. The static half is encryptionKeyPurposeInfo.ts.
 */
import { VIEWING_PURPOSE, type PurposeDefinition } from '@/services/cip9001/encryptionKeys';
import { viewingPurpose, type ViewingScopeDeps } from '@/services/cip9002/viewingPurpose';

export function encryptionKeyPurposes(deps: ViewingScopeDeps): Readonly<Record<string, PurposeDefinition>> {
  return { [VIEWING_PURPOSE]: viewingPurpose(deps) };
}

/** The table's own entry for `name`, never an Object.prototype member: anything else is not available. */
export function purposeFrom(table: Readonly<Record<string, PurposeDefinition>>, name: string): PurposeDefinition | null {
  return Object.prototype.hasOwnProperty.call(table, name) ? table[name] : null;
}
