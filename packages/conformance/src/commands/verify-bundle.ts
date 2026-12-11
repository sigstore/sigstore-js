import { Args, Command, Flags } from '@oclif/core';
import { Bundle, bundleFromJSON, MessageSignature } from '@sigstore/bundle';
import { SignedEntity, toSignedEntity, Verifier } from '@sigstore/verify';
import { ec as EC } from 'elliptic';
import { existsSync } from 'fs';
import fs from 'fs/promises';
import crypto from 'node:crypto';
import { trustMaterialFromPath, trustMaterialFromTUF } from '../trust';

// Supported digest algorithms mapped to their hex-encoded digest lengths
const DIGEST_HEX_LENGTHS: Record<string, number> = {
  sha256: 64,
  sha384: 96,
  sha512: 128,
};

export default class VerifyBundle extends Command {
  static override flags = {
    bundle: Flags.string({
      description: 'path to bundle',
      required: true,
    }),
    'certificate-identity': Flags.string({
      description:
        'The expected identity in the signing ceritifcate SAN extension',
      required: false,
    }),
    'certificate-oidc-issuer': Flags.string({
      description: 'the expected OIDC issuer for the signing certificate',
      required: false,
    }),
    key: Flags.string({
      description: 'path to PEM-encoded public key file',
      required: false,
    }),
    'trusted-root': Flags.string({
      description: 'path to trusted root',
      required: false,
    }),
    staging: Flags.boolean({
      description: 'whether to use the staging environment',
      default: false,
    }),
  };

  static override args = {
    fileOrDigest: Args.string({
      description: 'path to the artifact to verify, or its digest',
      required: true,
    }),
  };

  public async run(): Promise<void> {
    const { args, flags } = await this.parse(VerifyBundle);

    const keyPath = flags['key'];

    if (
      !keyPath &&
      (!flags['certificate-identity'] || !flags['certificate-oidc-issuer'])
    ) {
      this.error(
        '--certificate-identity and --certificate-oidc-issuer are required when --key is not provided'
      );
    }

    const trustedRootPath = flags['trusted-root'];
    const bundle = await fs
      .readFile(flags.bundle)
      .then((data) => JSON.parse(data.toString()))
      .then((json) => bundleFromJSON(json));

    const trustMaterial = trustedRootPath
      ? await trustMaterialFromPath(trustedRootPath)
      : await trustMaterialFromTUF(flags['staging']);

    // Override the public key finder with the externally-provided key
    if (keyPath) {
      const keyPEM = await fs.readFile(keyPath);
      const publicKey = crypto.createPublicKey(keyPEM);
      trustMaterial.publicKey = () => ({
        publicKey,
        validFor: () => true,
      });
    }

    const verifier = new Verifier(trustMaterial);

    const signedEntity = isDigest(args.fileOrDigest)
      ? await signedEntityFromDigest(bundle, args.fileOrDigest)
      : await signedEntityFromFile(bundle, args.fileOrDigest);

    if (keyPath) {
      verifier.verify(signedEntity);
    } else {
      const policy = {
        subjectAlternativeName: flags['certificate-identity'],
        extensions: { issuer: flags['certificate-oidc-issuer'] },
      };
      verifier.verify(signedEntity, policy);
    }
  }
}

// Initialize SignedEntity with the artifact to verify
async function signedEntityFromFile(
  bundle: Bundle,
  fileOrDigest: string
): Promise<SignedEntity> {
  const artifact = await fs.readFile(fileOrDigest);
  return toSignedEntity(bundle, artifact);
}

// Initialize SignedEntity with the digest of the artifact to verify
async function signedEntityFromDigest(
  bundle: Bundle,
  digest: string
): Promise<SignedEntity> {
  const signedEntity = toSignedEntity(bundle);

  if (bundle.content.$case === 'messageSignature') {
    signedEntity.signature = new MessageDigestSignatureContent(
      bundle.content.messageSignature,
      digest.split(':')[1]
    );
  }

  return signedEntity;
}

function isDigest(fileOrDigest: string): boolean {
  const match = /^(sha256|sha384|sha512):([0-9a-f]+)$/i.exec(fileOrDigest);

  return (
    match !== null &&
    match[2].length === DIGEST_HEX_LENGTHS[match[1].toLowerCase()] &&
    !existsSync(fileOrDigest)
  );
}

// Signature content implementation which can verify an artifact's signature
// given the digest of the artifact. The default implementation requires the
// artifact itself, which is not available when verifying a digest.
// The crypto library in Node.js does not provide a way to verify a signature
// given only the digest of the signed data. To work around this, we're using
// the elliptic library to verify the signature on the digest directly.
class MessageDigestSignatureContent {
  constructor(
    private messageSignature: MessageSignature,
    private digest: string
  ) {
    this.messageSignature = messageSignature;
    this.digest = digest;
  }

  get signature(): Buffer {
    return this.messageSignature.signature;
  }

  public compareSignature(signature: Buffer): boolean {
    return crypto.timingSafeEqual(signature, this.signature);
  }

  public compareDigest(digest: Buffer): boolean {
    return crypto.timingSafeEqual(
      digest,
      this.messageSignature.messageDigest.digest
    );
  }

  public compareSignedDigest(digest: Buffer): boolean {
    return this.compareDigest(digest);
  }

  verifySignature(key: crypto.KeyObject): boolean {
    // Export public key to JWK format
    const jwk = key.export({ format: 'jwk' });
    const ec = initEC(key.asymmetricKeyDetails?.namedCurve);

    // Create an elliptic-compatible key from the JWK
    const eckey = ec.keyFromPublic(
      {
        x: Buffer.from(jwk.x!, 'base64').toString('hex'),
        y: Buffer.from(jwk.y!, 'base64').toString('hex'),
      },
      'hex'
    );

    return eckey.verify(this.digest, this.signature);
  }
}

function initEC(curve: string | undefined): EC {
  console.log(curve);
  switch (curve) {
    case 'prime256v1':
      return new EC('p256');
    case 'secp384r1':
      return new EC('p384');
    default:
      throw new Error(`unsupported curve: ${curve}`);
  }
}
