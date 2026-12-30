{-# LANGUAGE CPP                        #-}
{-# LANGUAGE DeriveLift                 #-}
{-# LANGUAGE DerivingStrategies         #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE LambdaCase                 #-}
{-# LANGUAGE OverloadedStrings          #-}
{-# LANGUAGE QuasiQuotes                #-}
{-# LANGUAGE TemplateHaskell            #-}
{-# LANGUAGE TupleSections              #-}
{-# LANGUAGE TypeApplications           #-}
{-# OPTIONS_GHC -fno-warn-unused-top-binds #-}
{-|
  Module      : Auth.Biscuit.Crypto
  Copyright   : © Clément Delafargue, 2021
  License     : BSD-3-Clause
  Maintainer  : clement@delafargue.name
  Cryptographic helpers for biscuit signatures
-}
module Auth.Biscuit.Crypto
  ( SignedBlock
  , Blocks
  , signAuthority
  , signAttenuationBlock
  , signExternalBlock
  , sign3rdPartyBlockV1
  , verifyBlocks
  , verifySecretProof
  , verifySignatureProof
  , getSignatureProof
  , verifyExternalSigV1
  , Algorithm (..)
  , algorithmToPb
  , algorithmFromPb
  , PublicKey
  , pkBytes
  , pkAlgorithm
  , readPublicKey
  , readEd25519PublicKey
  , renderPublicKey
  , serializePublicKeyText
  , parsePublicKeyText
  , SecretKey
  , skBytes
  , skAlgorithm
  , readSecretKey
  , readEd25519SecretKey
  , serializeSecretKeyText
  , parseSecretKeyText
  , Signature
  , sigBytes
  , signature
  , generateSecretKey
  , toPublic
  , sign
  , verify
  , encodeEcdsaSignature
  , decodeEcdsaSignature
  ) where

import           Control.Arrow              ((&&&))
import           Control.Monad              (guard, unless)
import           Data.Foldable              (asum)
import           Crypto.ECC                 (Curve_P256R1,
                                             EllipticCurve (..),
                                             EllipticCurveSec1PointCompression (..))
import           Crypto.Error               (maybeCryptoError)
import           Crypto.Hash.Algorithms     (SHA256 (..))
import qualified Crypto.PubKey.ECDSA        as ECDSA
import qualified Crypto.PubKey.Ed25519      as Ed25519
import           Data.Bits                  (shiftL, shiftR, testBit, (.&.),
                                             (.|.))
import           Data.ByteArray             (convert)
import           Data.ByteString            (ByteString)
import qualified Data.ByteString            as BS
import           Data.Function              (on)
import           Data.Int                   (Int32)
import           Data.List.NonEmpty         (NonEmpty (..))
import           Data.Maybe                 (fromJust, fromMaybe, isJust)
import           Data.Proxy                 (Proxy (..))
import           Data.Text                  (Text)
import           Data.Text.Encoding         (decodeUtf8)
import           Instances.TH.Lift          ()
import           Language.Haskell.TH.Syntax

import qualified Auth.Biscuit.Proto         as PB
import           Auth.Biscuit.Utils         (encodeHex', decodeHex,
                                             rightToMaybe)
import qualified Data.Serialize             as PB

-- | Signature algorithms supported by this library
data Algorithm
  = Ed25519
  | Secp256r1
  deriving stock (Eq, Ord, Show, Enum, Bounded, Lift)

algorithmToPb :: Algorithm -> PB.Algorithm
algorithmToPb = \case
  Ed25519   -> PB.Ed25519
  Secp256r1 -> PB.SECP256R1

algorithmFromPb :: PB.Algorithm -> Either String Algorithm
algorithmFromPb = \case
  PB.Ed25519   -> Right Ed25519
  PB.SECP256R1 -> Right Secp256r1
  PB.SECP384R1 -> Left "Unsupported algorithm: secp384r1"

algorithmName :: Algorithm -> ByteString
algorithmName = \case
  Ed25519   -> "ed25519"
  Secp256r1 -> "secp256r1"

p256 :: Proxy Curve_P256R1
p256 = Proxy

data PublicKey
  = Ed25519PublicKey Ed25519.PublicKey
  | P256PublicKey (ECDSA.PublicKey Curve_P256R1)

instance Eq PublicKey where
  (==) = (==) `on` (pkAlgorithm &&& pkBytes)

instance Ord PublicKey where
  compare = compare `on` serializePublicKey

instance Show PublicKey where
  show = show . renderPublicKey

instance Lift PublicKey where
  lift pk = [| fromJust $ readPublicKey $(lift $ pkAlgorithm pk) $(lift $ pkBytes pk) |]
#if MIN_VERSION_template_haskell(2,17,0)
  liftTyped = liftCode . unsafeTExpCoerce . lift
#else
  liftTyped = unsafeTExpCoerce . lift
#endif

data SecretKey
  = Ed25519SecretKey Ed25519.SecretKey
  | P256SecretKey (ECDSA.PrivateKey Curve_P256R1)

instance Eq SecretKey where
  (==) = (==) `on` (skAlgorithm &&& skBytes)

instance Show SecretKey where
  show sk = "SecretKey " <> show (skAlgorithm sk) <> " <redacted>"

newtype Signature = Signature ByteString
  deriving newtype (Eq, Show)

signature :: ByteString -> Signature
signature = Signature

sigBytes :: Signature -> ByteString
sigBytes (Signature b) = b

pkAlgorithm :: PublicKey -> Algorithm
pkAlgorithm = \case
  Ed25519PublicKey _ -> Ed25519
  P256PublicKey _    -> Secp256r1

skAlgorithm :: SecretKey -> Algorithm
skAlgorithm = \case
  Ed25519SecretKey _ -> Ed25519
  P256SecretKey _    -> Secp256r1

readPublicKey :: Algorithm -> ByteString -> Maybe PublicKey
readPublicKey Ed25519 bs = Ed25519PublicKey <$> maybeCryptoError (Ed25519.publicKey bs)
readPublicKey Secp256r1 bs = do
  guard $ BS.length bs == 33
  P256PublicKey <$> maybeCryptoError (decodePointCompressed p256 bs)

readEd25519PublicKey :: ByteString -> Maybe PublicKey
readEd25519PublicKey = readPublicKey Ed25519

readSecretKey :: Algorithm -> ByteString -> Maybe SecretKey
readSecretKey Ed25519 bs = Ed25519SecretKey <$> maybeCryptoError (Ed25519.secretKey bs)
readSecretKey Secp256r1 bs = do
  sk <- maybeCryptoError (ECDSA.decodePrivate p256 bs)
  guard $ ECDSA.scalarIsValid p256 sk
  pure $ P256SecretKey sk

readEd25519SecretKey :: ByteString -> Maybe SecretKey
readEd25519SecretKey = readSecretKey Ed25519

-- | Generate a public key from a secret key
toPublic :: SecretKey -> PublicKey
toPublic = \case
  Ed25519SecretKey sk -> Ed25519PublicKey $ Ed25519.toPublic sk
  P256SecretKey sk    -> P256PublicKey $ ECDSA.toPublic p256 sk

generateSecretKey :: Algorithm -> IO SecretKey
generateSecretKey = \case
  Ed25519   -> Ed25519SecretKey <$> Ed25519.generateSecretKey
  Secp256r1 -> P256SecretKey <$> curveGenerateScalar p256

-- | ECDSA signatures use deterministic nonces (RFC 6979)
sign :: SecretKey -> ByteString -> Signature
sign (Ed25519SecretKey sk) payload =
  Signature . convert $ Ed25519.sign sk (Ed25519.toPublic sk) payload
sign (P256SecretKey sk) payload =
  Signature . encodeEcdsaSignature . ECDSA.signatureToIntegers p256 $
    ECDSA.signDeterministic p256 SHA256 sk SHA256 payload

verify :: PublicKey -> ByteString -> Signature -> Bool
verify (Ed25519PublicKey pk) payload (Signature sig) =
  case maybeCryptoError (Ed25519.signature sig) of
    Just sig' -> Ed25519.verify pk payload sig'
    Nothing   -> False
verify (P256PublicKey pk) payload (Signature sig) =
  case maybeCryptoError . ECDSA.signatureFromIntegers p256 =<< decodeEcdsaSignature sig of
    Just sig' -> ECDSA.verify p256 SHA256 pk sig' payload
    Nothing   -> False

pkBytes :: PublicKey -> ByteString
pkBytes = \case
  Ed25519PublicKey pk -> convert pk
  P256PublicKey pk    -> ECDSA.encodePublicCompressed p256 pk

skBytes :: SecretKey -> ByteString
skBytes = \case
  Ed25519SecretKey sk -> convert sk
  P256SecretKey sk    -> ECDSA.encodePrivate p256 sk

-- | Render a public key as @<algorithm>/<hex bytes>@
serializePublicKeyText :: PublicKey -> ByteString
serializePublicKeyText pk = algorithmName (pkAlgorithm pk) <> "/" <> encodeHex' (pkBytes pk)

renderPublicKey :: PublicKey -> Text
renderPublicKey = decodeUtf8 . serializePublicKeyText

-- | Render a secret key as @<algorithm>-private/<hex bytes>@
serializeSecretKeyText :: SecretKey -> ByteString
serializeSecretKeyText sk = algorithmName (skAlgorithm sk) <> "-private/" <> encodeHex' (skBytes sk)

parsePrefixed :: ByteString -> (Algorithm -> ByteString -> Maybe a) -> ByteString -> Maybe a
parsePrefixed suffix readKey bs =
  let parseWith alg = do
        hexBytes <- BS.stripPrefix (algorithmName alg <> suffix <> "/") bs
        readKey alg =<< rightToMaybe (decodeHex hexBytes)
   in asum $ parseWith <$> [minBound .. maxBound]

-- | Parse a public key from @<algorithm>/<hex bytes>@
parsePublicKeyText :: ByteString -> Maybe PublicKey
parsePublicKeyText = parsePrefixed "" readPublicKey

-- | Parse a secret key from @<algorithm>-private/<hex bytes>@
parseSecretKeyText :: ByteString -> Maybe SecretKey
parseSecretKeyText = parsePrefixed "-private" readSecretKey

-- | DER encoding of an ECDSA signature (@SEQUENCE { r INTEGER, s INTEGER }@)
encodeEcdsaSignature :: (Integer, Integer) -> ByteString
encodeEcdsaSignature (r, s) =
  let encodeLength n
        | n < 0x80 = BS.singleton (fromIntegral n)
        | otherwise =
            let bytes = integerBytes n
             in BS.singleton (0x80 .|. fromIntegral (BS.length bytes)) <> bytes
      tlv tag content = BS.singleton tag <> encodeLength (toInteger $ BS.length content) <> content
      derInteger i =
        let bytes = integerBytes i
         in tlv 0x02 $ if BS.null bytes || testBit (BS.head bytes) 7
                       then BS.cons 0 bytes
                       else bytes
   in tlv 0x30 $ derInteger r <> derInteger s

-- | Strict DER decoding of an ECDSA signature. Only non-negative integers in
-- their minimal encoding are accepted, without trailing data.
decodeEcdsaSignature :: ByteString -> Maybe (Integer, Integer)
decodeEcdsaSignature bs = do
  (content, rest) <- getTlv 0x30 bs
  guard $ BS.null rest
  (r, rest') <- getInteger content
  (s, rest'') <- getInteger rest'
  guard $ BS.null rest''
  pure (r, s)
  where
    getLength input = do
      (b, rest) <- BS.uncons input
      if b < 0x80
      then pure (fromIntegral b, rest)
      else do
        let count = fromIntegral (b .&. 0x7f)
            (lenBytes, rest') = BS.splitAt count rest
        guard $ count > 0 && count <= 4 && BS.length lenBytes == count
        guard $ BS.head lenBytes /= 0
        let len = bytesInteger lenBytes
        guard $ len >= 0x80
        pure (fromIntegral len, rest')
    getTlv tag input = do
      (t, rest) <- BS.uncons input
      guard $ t == tag
      (len, rest') <- getLength rest
      let (content, rest'') = BS.splitAt len rest'
      guard $ BS.length content == len
      pure (content, rest'')
    getInteger input = do
      (content, rest) <- getTlv 0x02 input
      (first, others) <- BS.uncons content
      guard $ not (testBit first 7)
      unless (BS.null others) $
        guard $ first /= 0 || testBit (BS.head others) 7
      pure (bytesInteger content, rest)

integerBytes :: Integer -> ByteString
integerBytes = BS.reverse . BS.unfoldr step
  where
    step 0 = Nothing
    step n = Just (fromIntegral (n .&. 0xff), n `shiftR` 8)

bytesInteger :: ByteString -> Integer
bytesInteger = BS.foldl' (\acc b -> (acc `shiftL` 8) .|. fromIntegral b) 0
type SignedBlock =
  ( ByteString -- payload
  , Signature -- signature
  , PublicKey -- nextKey
  , Maybe (Signature, PublicKey) -- externalKey
  , Maybe Int -- version
  )
type Blocks = NonEmpty SignedBlock

type AnySignedBlock a =
  ( ByteString -- payload
  , a
  , PublicKey -- nextKey
  , Maybe (Signature, PublicKey) -- externalKey
  , Maybe Int -- version
  )
-- | Biscuit 2.0 allows multiple signature algorithms.
-- The spec mandates flagging
-- each publicKey with an algorithm identifier when serializing it. The
-- serializing itself is handled by protobuf, but we still need to manually
-- serialize keys when we include them in something we want sign (block
-- signatures, and the final signature for sealed tokens).
serializePublicKey :: PublicKey -> ByteString
serializePublicKey pk =
  let keyBytes = pkBytes pk
      algId :: Int32
      algId = fromIntegral $ fromEnum $ algorithmToPb $ pkAlgorithm pk
      -- The spec mandates that we serialize the algorithm id as a little-endian int32
      algBytes = PB.runPut $ PB.putInt32le algId
   in algBytes <> keyBytes

signBlockV0 :: Algorithm
            -> SecretKey
            -> ByteString
            -> Maybe (Signature, PublicKey)
            -> IO (SignedBlock, SecretKey)
signBlockV0 nextAlg sk payload eSig = do
  (nextPk, nextSk) <- (toPublic &&& id) <$> generateSecretKey nextAlg
  let toSign = getSignaturePayloadV0 (payload, (), nextPk, eSig, Nothing)
      sig = sign sk toSign
  pure ((payload, sig, nextPk, eSig, Nothing), nextSk)

signExternalBlockV0 :: Algorithm
                    -> SecretKey
                    -> SecretKey
                    -> PublicKey
                    -> ByteString
                    -> IO (SignedBlock, SecretKey)
signExternalBlockV0 nextAlg sk eSk pk payload =
  let eSig = sign3rdPartyBlockV0 eSk pk payload
   in signBlockV0 nextAlg sk payload (Just eSig)

sign3rdPartyBlockV0 :: SecretKey
                    -> PublicKey
                    -> ByteString
                    -> (Signature, PublicKey)
sign3rdPartyBlockV0 eSk nextPk payload =
  let toSign = payload <> serializePublicKey nextPk
      ePk = toPublic eSk
      eSig = sign eSk toSign
   in (eSig, ePk)

getSignatureProof :: SignedBlock -> SecretKey -> Signature
getSignatureProof (lastPayload, Signature lastSig, lastPk, _, _) nextSecret =
  let toSign = lastPayload <> serializePublicKey lastPk <> lastSig
   in sign nextSecret toSign

getSignaturePayloadV0 :: AnySignedBlock a -> ByteString
getSignaturePayloadV0 (p, _, nextPk, ePk, _) =
  p <> foldMap (sigBytes . fst) ePk <> serializePublicKey nextPk

-- | The data signed by the external key is the payload for the current block + the public key from
-- the previous block: this prevents signature reuse (the external signature cannot be used on another
-- token)
getExternalSignaturePayloadV0 :: PublicKey -> SignedBlock -> Maybe (PublicKey, ByteString, Signature)
getExternalSignaturePayloadV0 pkN (payload, _, _, Just (eSig, ePk), _) = Just (ePk, payload <> serializePublicKey pkN, eSig)
getExternalSignaturePayloadV0 _ _ = Nothing

getAuthoritySignaturePayloadV1 :: ByteString -> PublicKey -> ByteString
getAuthoritySignaturePayloadV1 p nextPk =
  "\0BLOCK\0" <>
  "\0VERSION\0" <> PB.runPut (PB.putInt32le 1) <>
  "\0PAYLOAD\0" <> p <>
  serializePublicKeyV1 nextPk

getBlockSignaturePayloadV1 :: ByteString -> PublicKey -> Maybe (Signature, PublicKey) -> Signature -> ByteString
getBlockSignaturePayloadV1 p nextPk ePk prevSig =
  getAuthoritySignaturePayloadV1 p nextPk <>
    "\0PREVSIG\0" <> sigBytes prevSig <>
    foldMap serializeExternalSignatureV1 ePk

getExternalSignaturePayloadV1 :: ByteString -> Signature -> ByteString
getExternalSignaturePayloadV1 payload prevSig =
  "\0EXTERNAL\0" <>
  "\0VERSION\0" <> PB.runPut (PB.putInt32le 1) <>
  "\0PAYLOAD\0" <> payload <>
  "\0PREVSIG\0" <> sigBytes prevSig

serializePublicKeyV1 :: PublicKey -> ByteString
serializePublicKeyV1 pk =
  let keyBytes = pkBytes pk
      algId :: Int32
      algId = fromIntegral $ fromEnum $ algorithmToPb $ pkAlgorithm pk
      -- The spec mandates that we serialize the algorithm id as a little-endian int32
      algBytes = PB.runPut $ PB.putInt32le algId
   in "\0ALGORITHM\0" <> algBytes <>
      "\0NEXTKEY\0" <> keyBytes

serializeExternalSignatureV1 :: (Signature, PublicKey) -> ByteString
serializeExternalSignatureV1 (sig, _) = "\0EXTERNALSIG\0" <> sigBytes sig

getSignature :: SignedBlock -> Signature
getSignature (_, sig, _, _, _) = sig

getPublicKey :: SignedBlock -> PublicKey
getPublicKey (_, _, pk, _, _) = pk

-- | When adding a pre-signed third-party block to a token, we make sure the third-party block is correctly
-- signed (pk-signature match, and the third-party block is pinned to the last biscuit block)
verifyExternalSigV0 :: PublicKey -> (ByteString, Signature, PublicKey) -> Bool
verifyExternalSigV0 previousPk (payload, eSig, ePk) =
  verify ePk (payload <> serializePublicKey previousPk) eSig

-- | When adding a pre-signed third-party block to a token, we make sure the third-party block is correctly
-- signed (pk-signature match, and the third-party block is pinned to the last biscuit block)
verifyExternalSigV1 :: Signature -> (ByteString, Signature, PublicKey) -> Bool
verifyExternalSigV1 prevSig (payload, eSig, ePk) =
  verify ePk (getExternalSignaturePayloadV1 payload prevSig) eSig

verifyAuthorityBlock :: SignedBlock -> PublicKey -> Bool
verifyAuthorityBlock b@(payload, sig, nextPk, _, version) rootPk =
  case fromMaybe 0 version of
    0 -> verify rootPk (getSignaturePayloadV0 b) sig
    1 -> verify rootPk (getAuthoritySignaturePayloadV1 payload nextPk) sig
    _ -> False

verifyAttenuationBlock :: SignedBlock -> SignedBlock -> Bool
verifyAttenuationBlock block previousBlock =
  let (payload, sig, nextPk, eSig', version) = block
      (_, prevSig, pk, _, _) = previousBlock
   in case (fromMaybe 0 version, eSig') of
        (0, Nothing) -> verify pk (getSignaturePayloadV0 block) sig
        (0, Just _)  -> False -- reject third-party blocks with v0 signatures
        (1, Nothing) -> verify pk (getBlockSignaturePayloadV1 payload nextPk eSig' prevSig) sig
        (1, Just (eSig, ePk)) ->
          let sv = verify pk (getBlockSignaturePayloadV1 payload nextPk eSig' prevSig) sig
              ev = verify ePk (getExternalSignaturePayloadV1 payload prevSig) eSig
           in sv && ev
        _          -> False

verifyBlocks :: Blocks
             -> PublicKey
             -> Bool
verifyBlocks (authority :| attenuationBlocks) rootPk =
  let attenuationBlocks' = zip attenuationBlocks (authority : attenuationBlocks)
   in verifyAuthorityBlock authority rootPk
  && all (uncurry verifyAttenuationBlock) attenuationBlocks'

verifySecretProof :: SecretKey
                  -> SignedBlock
                  -> Bool
verifySecretProof nextSecret (_, _, lastPk, _, _) =
  lastPk == toPublic nextSecret


verifySignatureProof :: Signature
                     -> SignedBlock
                     -> Bool
verifySignatureProof extraSig (lastPayload, Signature lastSig, lastPk, _, _) =
  let toSign = lastPayload <> serializePublicKey lastPk <> lastSig
   in verify lastPk toSign extraSig

signAuthorityBlockV1 :: Algorithm -> SecretKey -> ByteString -> IO (SignedBlock, SecretKey)
signAuthorityBlockV1 nextAlg sk payload = do
  (nextPk, nextSk) <- (toPublic &&& id) <$> generateSecretKey nextAlg
  let toSign = getAuthoritySignaturePayloadV1 payload nextPk
      sig = sign sk toSign
  pure ((payload, sig, nextPk, Nothing, Just 1), nextSk)

signAttenuationBlockV1 :: Algorithm -> SecretKey -> Signature -> ByteString -> Maybe (Signature, PublicKey) -> IO (SignedBlock, SecretKey)
signAttenuationBlockV1 nextAlg sk prevSig payload ePk = do
  (nextPk, nextSk) <- (toPublic &&& id) <$> generateSecretKey nextAlg
  let toSign = getBlockSignaturePayloadV1 payload nextPk ePk prevSig
      sig = sign sk toSign
  pure ((payload, sig, nextPk, ePk, Just 1), nextSk)

sign3rdPartyBlockV1 :: SecretKey
                    -> Signature
                    -> ByteString
                    -> (Signature, PublicKey)
sign3rdPartyBlockV1 eSk prevSig payload =
  let toSign = getExternalSignaturePayloadV1 payload prevSig
      ePk = toPublic eSk
      eSig = sign eSk toSign
   in (eSig, ePk)

signAuthority :: Algorithm
              -> SecretKey
              -> (ByteString, Int)
              -> IO (SignedBlock, SecretKey)
signAuthority nextAlg secretKey (payload, blockVersion)
  | blockVersion >= 6 = signAuthorityBlockV1 nextAlg secretKey payload
  | otherwise = signBlockV0 nextAlg secretKey payload Nothing

signAttenuationBlock :: Algorithm
                     -> SecretKey
                     -> Signature
                     -> (ByteString, Int)
                     -> Maybe (Signature, PublicKey)
                     -> IO (SignedBlock, SecretKey)
signAttenuationBlock nextAlg secretKey prevSig (payload, blockVersion) ePk
  | blockVersion >= 6 || isJust ePk = signAttenuationBlockV1 nextAlg secretKey prevSig payload ePk
  | otherwise = signBlockV0 nextAlg secretKey payload ePk

signExternalBlock :: Algorithm
                  -> SecretKey
                  -> Signature
                  -> (ByteString, Int)
                  -> SecretKey
                  -> IO (SignedBlock, SecretKey)
signExternalBlock nextAlg secretKey prevSig (payload, blockVersion) eSk =
   let ePk = sign3rdPartyBlockV1 eSk prevSig payload
    in signAttenuationBlock nextAlg secretKey prevSig (payload, blockVersion) (Just ePk)
