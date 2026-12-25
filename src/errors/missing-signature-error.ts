import { VerificationError } from './verification-error';

/**
 * Thrown when a message that must be signed has no signatures
 */
export class MissingSignatureError extends VerificationError {
}
