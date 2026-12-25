import { VerificationError } from './verification-error';

/**
 * Thrown when a signature does not match the message
 */
export class InvalidSignatureError extends VerificationError {
}
