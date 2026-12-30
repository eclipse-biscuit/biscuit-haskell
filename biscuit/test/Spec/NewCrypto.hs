{-# LANGUAGE DuplicateRecordFields #-}
{-# LANGUAGE NamedFieldPuns        #-}
{-# LANGUAGE OverloadedStrings     #-}
{-# LANGUAGE RecordWildCards       #-}
{- HLINT ignore "Reduce duplication" -}
{-
  Copyright   : © Clément Delafargue, 2021
  License     : BSD-3-Clause
-}
module Spec.NewCrypto (specs) where

import           Data.ByteString     (ByteString)
import qualified Data.ByteString     as BS
import           Data.List.NonEmpty  (NonEmpty ((:|)))
import qualified Data.List.NonEmpty  as NE
import           Data.Maybe          (fromJust, isJust)
import           Test.Tasty
import           Test.Tasty.HUnit

import           Auth.Biscuit.Crypto
import           Auth.Biscuit.Utils  (decodeHex)

-- This test module is only there to test the crypto layer of biscuits,
-- so we define a custom token type that only cares about the envelope,
-- not the actual payload
data Token = Token
  { payload :: Blocks
  , privKey :: SecretKey
  }

data SealedToken = SealedToken
  { payload :: Blocks
  , sig     :: Signature
  }

signToken :: Algorithm -> ByteString -> SecretKey -> IO Token
signToken nextAlg p sk = do
  (signedBlock, privKey) <- signAuthority nextAlg sk (p, 3)
  pure Token
    { payload = pure signedBlock
    , privKey
    }

snocNE :: NonEmpty a -> a -> NonEmpty a
snocNE (h :| t) e = h :| (t <> [e])

append :: Algorithm -> Token -> ByteString -> IO Token
append nextAlg t@Token{payload} p = do
  let (_, lastSig, _, _, _) = NE.last payload
  (signedBlock, privKey) <- signAttenuationBlock nextAlg (privKey t) lastSig (p, 3) Nothing
  pure Token
    { payload = snocNE payload signedBlock
    , privKey
    }

appendSigned :: Algorithm -> Token -> SecretKey -> ByteString -> IO Token
appendSigned nextAlg t@Token{payload} eSk p = do
  let (_, lastSig, _, _, _) = NE.last payload
  (signedBlock, privKey) <- signExternalBlock nextAlg (privKey t) lastSig (p, 3) eSk
  pure Token
    { payload = snocNE payload signedBlock
    , privKey
    }

seal :: Token -> SealedToken
seal Token{payload,privKey} =
  let lastBlock = NE.last payload
   in SealedToken
        { sig = getSignatureProof lastBlock privKey
        , payload
        }

verifyToken :: Token
            -> PublicKey
            -> Bool
verifyToken Token{payload, privKey} rootPk =
  let blocks = payload
      sigChecks = verifyBlocks blocks rootPk
      lastCheck = verifySecretProof privKey (NE.last payload)
  in sigChecks && lastCheck

verifySealedToken :: SealedToken
                  -> PublicKey
                  -> Bool
verifySealedToken SealedToken{payload, sig} rootPk =
  let blocks = payload
      sigChecks = verifyBlocks blocks rootPk
      lastCheck = verifySignatureProof sig (NE.last payload)
  in sigChecks && lastCheck

algorithms :: [Algorithm]
algorithms = [minBound .. maxBound]

-- | Root key algorithm and next keys algorithm
type Algs = (Algorithm, Algorithm)

specs :: TestTree
specs = testGroup "new biscuit crypto"
  [ testGroup "keys"
      [ keyRoundtrips
      , p256KeyEncoding
      , textVectors
      ]
  , testGroup "ECDSA signatures"
      [ derRoundtrips
      , derRejections
      , rfc6979Vector
      , highSAccepted
      ]
  , testGroup "signature algorithms" $
      [ testGroup (show rootAlg <> " root key, " <> show nextAlg <> " next keys")
          [ testGroup "signature algorithm - normal"
              [ singleBlockRoundtrip algs
              , multiBlockRoundtrip algs
              , tamperedAuthority algs
              , tamperedBlock algs
              , removedBlock algs
              ]
          , testGroup "signature algorithm - sealed"
              [ singleBlockRoundtripSealed algs
              , multiBlockRoundtripSealed algs
              , tamperedAuthoritySealed algs
              , tamperedBlockSealed algs
              , removedBlockSealed algs
              ]
          , testGroup "external signatures" $
              [ testGroup (show eAlg <> " external key")
                  [ multiBlockRoundtripWithExternal algs eAlg
                  , invalidExternalSig algs eAlg
                  ]
              | eAlg <- algorithms
              ]
          ]
      | rootAlg <- algorithms
      , nextAlg <- algorithms
      , let algs = (rootAlg, nextAlg)
      ]
  ]

hex :: ByteString -> ByteString
hex = either (error . show) id . decodeHex

keyRoundtrips :: TestTree
keyRoundtrips = testGroup "Key roundtrips"
  [ testCase (show alg) $ do
      sk <- generateSecretKey alg
      let pk = toPublic sk
      readSecretKey alg (skBytes sk) @?= Just sk
      readPublicKey alg (pkBytes pk) @?= Just pk
      parseSecretKeyText (serializeSecretKeyText sk) @?= Just sk
      parsePublicKeyText (serializePublicKeyText pk) @?= Just pk
      pkAlgorithm pk @?= alg
      skAlgorithm sk @?= alg
  | alg <- algorithms
  ]

p256KeyEncoding :: TestTree
p256KeyEncoding = testCase "secp256r1 key encoding" $ do
  sk <- generateSecretKey Secp256r1
  let bytes = pkBytes $ toPublic sk
  BS.length bytes @?= 33
  assertBool "compressed prefix" $ BS.head bytes `elem` [2, 3]
  readPublicKey Secp256r1 (BS.cons 4 $ BS.tail bytes) @?= Nothing
  readPublicKey Secp256r1 (BS.init bytes) @?= Nothing
  readPublicKey Secp256r1 (bytes <> "\0") @?= Nothing
  -- x = 1 is not the abscissa of a point on the curve
  readPublicKey Secp256r1 (BS.cons 2 $ BS.replicate 31 0 <> "\1") @?= Nothing
  -- x = 5 is
  assertBool "valid point" $ isJust $ readPublicKey Secp256r1 (BS.cons 2 $ BS.replicate 31 0 <> "\5")
  -- x >= p
  readPublicKey Secp256r1 (BS.cons 2 $ BS.replicate 32 0xff) @?= Nothing
  readPublicKey Ed25519 bytes @?= Nothing
  readSecretKey Secp256r1 (BS.replicate 32 0) @?= Nothing
  readSecretKey Secp256r1 (BS.replicate 32 0xff) @?= Nothing
  readSecretKey Secp256r1 (BS.replicate 31 1) @?= Nothing

textVectors :: TestTree
textVectors = testCase "Text representation" $ do
  let edSk = "ed25519-private/bf6065d753c4a2c679dcd28828ac625c6c713efee2d4dd4b9c9ff3c9a2b2f966"
      edPk = "ed25519/eb396fa7a681c614fefc5bd8d1fa0383f30a8c562a99d8e8a830286e844be074"
      p256Sk = "secp256r1-private/4e85237ab258ca7d53051073dd6c1e501ea4699f2fed6b0f5d399dc2a5f7d38f"
      p256Pk = "secp256r1/03b6d94743381d3452f11a1aec8d73b0a899827d48be2e4387112e4d2faacfcc29"
  serializeSecretKeyText <$> parseSecretKeyText edSk @?= Just edSk
  serializePublicKeyText <$> parsePublicKeyText edPk @?= Just edPk
  serializeSecretKeyText <$> parseSecretKeyText p256Sk @?= Just p256Sk
  serializePublicKeyText <$> parsePublicKeyText p256Pk @?= Just p256Pk
  renderPublicKey (fromJust $ parsePublicKeyText p256Pk) @?= "secp256r1/03b6d94743381d3452f11a1aec8d73b0a899827d48be2e4387112e4d2faacfcc29"
  parsePublicKeyText "eb396fa7a681c614fefc5bd8d1fa0383f30a8c562a99d8e8a830286e844be074" @?= Nothing
  parsePublicKeyText "secp384r1/03b6d94743381d3452f11a1aec8d73b0a899827d48be2e4387112e4d2faacfcc29" @?= Nothing
  parsePublicKeyText "ed25519-private/bf6065d753c4a2c679dcd28828ac625c6c713efee2d4dd4b9c9ff3c9a2b2f966" @?= Nothing
  parseSecretKeyText "ed25519/bf6065d753c4a2c679dcd28828ac625c6c713efee2d4dd4b9c9ff3c9a2b2f966" @?= Nothing

derRoundtrips :: TestTree
derRoundtrips = testCase "DER roundtrips" $ do
  let values = [0, 1, 0x7f, 0x80, 0xff, 0x100, 2 ^ (255 :: Int), 2 ^ (256 :: Int) - 1]
  sequence_
    [ decodeEcdsaSignature (encodeEcdsaSignature (r, s)) @?= Just (r, s)
    | r <- values, s <- values
    ]
  encodeEcdsaSignature (1, 0x80) @?= BS.pack [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x80]

derRejections :: TestTree
derRejections = testCase "DER strictness" $ do
  let valid = BS.pack [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]
  decodeEcdsaSignature valid @?= Just (1, 2)
  -- trailing data
  decodeEcdsaSignature (valid <> "\0") @?= Nothing
  -- trailing data inside the sequence
  decodeEcdsaSignature (BS.pack [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00]) @?= Nothing
  -- non-minimal integer
  decodeEcdsaSignature (BS.pack [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x02]) @?= Nothing
  -- negative integer
  decodeEcdsaSignature (BS.pack [0x30, 0x06, 0x02, 0x01, 0x81, 0x02, 0x01, 0x02]) @?= Nothing
  -- empty integer
  decodeEcdsaSignature (BS.pack [0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x02]) @?= Nothing
  -- non-minimal length
  decodeEcdsaSignature (BS.pack [0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]) @?= Nothing
  -- wrong tag
  decodeEcdsaSignature (BS.pack [0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]) @?= Nothing
  -- truncated
  decodeEcdsaSignature (BS.init valid) @?= Nothing

-- | RFC 6979 A.2.5, P-256 with SHA-256, message "sample"
rfc6979Vector :: TestTree
rfc6979Vector = testCase "RFC 6979 test vector" $ do
  let sk = fromJust . readSecretKey Secp256r1 $ hex "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
      pk = toPublic sk
      expected = encodeEcdsaSignature
        ( 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
        , 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8
        )
  pkBytes pk @?= hex "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
  sigBytes (sign sk "sample") @?= expected
  sign sk "sample" @?= sign sk "sample"
  verify pk "sample" (signature expected) @?= True
  verify pk "samplf" (signature expected) @?= False

p256Order :: Integer
p256Order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

highSAccepted :: TestTree
highSAccepted = testCase "Both low-S and high-S signatures are accepted" $ do
  sk <- generateSecretKey Secp256r1
  let pk = toPublic sk
      (r, s) = fromJust . decodeEcdsaSignature . sigBytes $ sign sk "payload"
      malleated = signature $ encodeEcdsaSignature (r, p256Order - s)
      outOfRange = signature $ encodeEcdsaSignature (r + p256Order, s)
  verify pk "payload" (signature $ encodeEcdsaSignature (r, s)) @?= True
  verify pk "payload" malleated @?= True
  verify pk "payload" outOfRange @?= False

singleBlockRoundtrip :: Algs -> TestTree
singleBlockRoundtrip (rootAlg, nextAlg) = testCase "Single block roundtrip" $ do
  sk <- generateSecretKey rootAlg
  let pk = toPublic sk
      content = "content"
  token <- signToken nextAlg content sk
  let res = verifyToken token pk
  res @?= True

multiBlockRoundtrip :: Algs -> TestTree
multiBlockRoundtrip (rootAlg, nextAlg) = testCase "Multi block roundtrip" $ do
  sk <- generateSecretKey rootAlg
  let pk = toPublic sk
      content = "content"
  token <- signToken nextAlg content sk
  attenuated <- append nextAlg token "block1"
  let res = verifyToken attenuated pk
  res @?= True

multiBlockRoundtripWithExternal :: Algs -> Algorithm -> TestTree
multiBlockRoundtripWithExternal (rootAlg, nextAlg) eAlg = testCase "Multi block with external signatures roundtrip" $ do
  sk <- generateSecretKey rootAlg
  eSk <- generateSecretKey eAlg
  let pk = toPublic sk
      content = "content"
  token <- signToken nextAlg content sk
  attenuated <- appendSigned nextAlg token eSk "block1"
  let res = verifyToken attenuated pk
  res @?= True

invalidExternalSig :: Algs -> Algorithm -> TestTree
invalidExternalSig (rootAlg, nextAlg) eAlg = testCase "Invalid external signature" $ do
  sk <- generateSecretKey rootAlg
  eSk <- generateSecretKey eAlg
  let pk = toPublic sk
      content = "content"
  token <- signToken nextAlg content sk
  attenuated <- appendSigned nextAlg token eSk "block1"
  let bogusSignature = sign eSk ("yolo yolo" :: ByteString)
      replaceExternalSig :: SignedBlock -> SignedBlock
      replaceExternalSig (p, s, pk, Just (_, ePk), v) = (p, s, pk, Just (bogusSignature, ePk), v)
      replaceExternalSig sb = sb
      tamper :: Blocks -> Blocks
      tamper = fmap replaceExternalSig
      tampered = alterPayload tamper attenuated
  let res = verifyToken tampered pk
  res @?= False

alterPayload :: (Blocks -> Blocks)
             -> Token
             -> Token
alterPayload f Token{..} = Token { payload = f payload, ..}

tamperedAuthority :: Algs -> TestTree
tamperedAuthority (rootAlg, nextAlg) = testCase "Tampered authority" $ do
  sk <- generateSecretKey rootAlg
  let pk = toPublic sk
      content = "content"
  token <- signToken nextAlg content sk
  attenuated <- append nextAlg token "block1"
  let tamper ((_, s, pk, eS, v) :| o) = ("tampered", s, pk, eS, v) :| o
      tampered = alterPayload tamper attenuated
  let res = verifyToken tampered pk
  res @?= False

tamperedBlock :: Algs -> TestTree
tamperedBlock (rootAlg, nextAlg) = testCase "Tampered block" $ do
  sk <- generateSecretKey rootAlg
  let pk = toPublic sk
      content = "content"
  token <- signToken nextAlg content sk
  attenuated <- append nextAlg token "block1"
  let tamper (h :| ((_, s, pk, eS, v): t)) = h :| (("tampered", s, pk, eS, v) : t)
      tampered = alterPayload tamper attenuated
  let res = verifyToken tampered pk
  res @?= False

removedBlock :: Algs -> TestTree
removedBlock (rootAlg, nextAlg) = testCase "Removed block" $ do
  sk <- generateSecretKey rootAlg
  let pk = toPublic sk
      content = "content"
  token <- signToken nextAlg content sk
  attenuated <- append nextAlg token "block1"
  let tamper (h :| _) = h :| []
      tampered = alterPayload tamper attenuated
  let res = verifyToken tampered pk
  res @?= False

singleBlockRoundtripSealed :: Algs -> TestTree
singleBlockRoundtripSealed (rootAlg, nextAlg) = testCase "Single block roundtrip" $ do
  sk <- generateSecretKey rootAlg
  let pk = toPublic sk
      content = "content"
  token <- seal <$> signToken nextAlg content sk
  let res = verifySealedToken token pk
  res @?= True

multiBlockRoundtripSealed :: Algs -> TestTree
multiBlockRoundtripSealed (rootAlg, nextAlg) = testCase "Multi block roundtrip" $ do
  sk <- generateSecretKey rootAlg
  let pk = toPublic sk
      content = "content"
  token <- signToken nextAlg content sk
  attenuated <- seal <$> append nextAlg token "block1"
  let res = verifySealedToken attenuated pk
  res @?= True

alterPayloadSealed :: (Blocks -> Blocks)
                   -> SealedToken
                   -> SealedToken
alterPayloadSealed f SealedToken{..} = SealedToken { payload = f payload, ..}

tamperedAuthoritySealed :: Algs -> TestTree
tamperedAuthoritySealed (rootAlg, nextAlg) = testCase "Tampered authority" $ do
  sk <- generateSecretKey rootAlg
  let pk = toPublic sk
      content = "content"
  token <- signToken nextAlg content sk
  attenuated <- seal <$> append nextAlg token "block1"
  let tamper ((_, s, pk, eS, v) :| o) = ("tampered", s, pk, eS, v) :| o
      tampered = alterPayloadSealed tamper attenuated
  let res = verifySealedToken tampered pk
  res @?= False

tamperedBlockSealed :: Algs -> TestTree
tamperedBlockSealed (rootAlg, nextAlg) = testCase "Tampered block" $ do
  sk <- generateSecretKey rootAlg
  let pk = toPublic sk
      content = "content"
  token <- signToken nextAlg content sk
  attenuated <- seal <$> append nextAlg token "block1"
  let tamper (h :| ((_, s, pk, eS, v): t)) = h :| (("tampered", s, pk, eS, v) : t)
      tampered = alterPayloadSealed tamper attenuated
  let res = verifySealedToken tampered pk
  res @?= False

removedBlockSealed :: Algs -> TestTree
removedBlockSealed (rootAlg, nextAlg) = testCase "Removed block" $ do
  sk <- generateSecretKey rootAlg
  let pk = toPublic sk
      content = "content"
  token <- signToken nextAlg content sk
  attenuated <- seal <$> append nextAlg token "block1"
  let tamper (h :| _) = h :| []
      tampered = alterPayloadSealed tamper attenuated
  let res = verifySealedToken tampered pk
  res @?= False
