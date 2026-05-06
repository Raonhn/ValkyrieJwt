import type { ValkyrieRequirement, ValkyrieValidationResult } from './types';
import { includesAll, includesAny } from './utils';

export class ValkyrieAuthorizationService {
  authorize(validation: ValkyrieValidationResult, requirement: ValkyrieRequirement = {}): boolean {
    if (!validation?.succeeded) {
      return false;
    }

    if (requirement.tenantId && validation.tenantId !== requirement.tenantId) {
      return false;
    }

    if (requirement.subject && validation.subject !== requirement.subject) {
      return false;
    }

    return includesAll(validation.roles ?? [], requirement.allRoles) &&
      includesAny(validation.roles ?? [], requirement.anyRoles) &&
      includesAll(validation.permissions ?? [], requirement.allPermissions) &&
      includesAny(validation.permissions ?? [], requirement.anyPermissions);
  }
}
