-- ============================================================
--  PhishServer.hs — Haskell HTTP Backend for PhishGuard
--  Serves JSON results on http://localhost:5050/scan
--
--  Install deps:  cabal install --lib network
--  Compile:       ghc PhishServer.hs -o phishserver
--  Run:           .\phishserver.exe
--  Then open:     phishguard.html in your browser
-- ============================================================

module Main where

import Data.Char          (toLower, isDigit)
import Data.List          (isPrefixOf, isInfixOf, isSuffixOf,
                           intercalate, group, sort)
import System.IO          (hPutStrLn, hSetBuffering, stdout, stderr,
                           BufferMode(..))
import Numeric            (showFFloat)
import Network.Socket
import Control.Exception  (try, SomeException)
import Control.Monad      (forever, void)
import Data.IORef


-- ============================================================
--  DATA TYPES
-- ============================================================

data Severity = Pass | Low | Med | High | Crit deriving (Show, Eq, Ord)

data Flag = Flag
  { flagName   :: String
  , flagDetail :: String
  , flagSev    :: Severity
  , flagPts    :: Int
  }

data ThreatTier = SAFE | LOW | MED | HIGH_ | CRIT_ deriving (Eq, Ord)

data ScanResult = ScanResult
  { srRaw     :: String
  , srScheme  :: String
  , srHost    :: String
  , srDomain  :: String
  , srTLD     :: String
  , srScore   :: Int
  , srFlags   :: [Flag]
  , srEntropy :: Double
  , srTier    :: ThreatTier
  }


-- ============================================================
--  WORD LISTS
-- ============================================================

suspiciousTLDs :: [String]
suspiciousTLDs = ["tk","ml","ga","cf","gq","pw","click","xyz","top",
                  "online","site","club","loan","win","free","tf"]

knownBrands :: [String]
knownBrands = ["paypal","google","amazon","microsoft","apple",
               "facebook","instagram","netflix","chase","wellsfargo","ebay","dropbox"]

phishKeywords :: [String]
phishKeywords = ["login","verify","secure","account","update","confirm",
                 "password","signin","wallet","suspended","validate","billing"]

urlShorteners :: [String]
urlShorteners = ["bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","adf.ly"]

typosquats :: [(String, String)]
typosquats =
  [("g00gle","Google"),("g0ogle","Google"),("go0gle","Google"),
   ("paypa1","PayPal"),("amaz0n","Amazon"),("micr0soft","Microsoft"),
   ("app1e","Apple"),("appl3","Apple"),("netf1ix","Netflix"),("netfl1x","Netflix")]


-- ============================================================
--  URL PARSER
-- ============================================================

parseURL :: String -> Maybe (String, String, String, String)
parseURL raw =
  case breakOn "://" raw of
    Nothing -> Nothing
    Just (sch, rest) ->
      let afterAuth     = dropWhile (== '/') rest
          (auth, pq)    = break (== '/') afterAuth
          host'         = case break (== '@') auth of
                            (_, [])  -> auth
                            (_, _:h) -> h
          host          = map toLower . takeWhile (/= ':') $ host'
          (path, query) = break (== '?') pq
      in  if null host then Nothing
          else Just (map toLower sch, host, map toLower path, map toLower query)

breakOn :: String -> String -> Maybe (String, String)
breakOn _ [] = Nothing
breakOn sep str
  | sep `isPrefixOf` str = Just ("", drop (length sep) str)
  | otherwise = case breakOn sep (tail str) of
      Nothing     -> Nothing
      Just (b, a) -> Just (head str : b, a)

splitDots :: String -> [String]
splitDots "" = [""]
splitDots s  = let (p, r) = break (== '.') s
               in  p : case r of [] -> []; (_:xs) -> splitDots xs

getTLD :: String -> String
getTLD = last . splitDots

getDomain :: String -> String
getDomain h = let ps = splitDots h in intercalate "." (drop (length ps - 2) ps)

subdomainCount :: String -> Int
subdomainCount h = max 0 (length (splitDots h) - 2)

isIPv4 :: String -> Bool
isIPv4 h = let ps = splitDots h in length ps == 4 && all (all isDigit) ps

brandInSubdomain :: String -> Maybe String
brandInSubdomain h =
  let subs = take (length (splitDots h) - 2) (splitDots h)
  in  foldr (\b acc -> if any (b `isInfixOf`) subs then Just b else acc) Nothing knownBrands

checkTyposquat :: String -> Maybe String
checkTyposquat host =
  foldr (\(p, b) acc -> if p `isInfixOf` host then Just b else acc) Nothing typosquats

phishKeywordIn :: String -> String -> Maybe String
phishKeywordIn path query =
  foldr (\kw acc -> if kw `isInfixOf` (path ++ query) then Just kw else acc) Nothing phishKeywords

isShortener :: String -> Bool
isShortener host = any (\s -> host == s || ('.' : s) `isSuffixOf` host) urlShorteners


-- ============================================================
--  SHANNON ENTROPY
-- ============================================================

shannonEntropy :: String -> Double
shannonEntropy [] = 0.0
shannonEntropy s  =
  let n    = fromIntegral (length s) :: Double
      freq = map length . group . sort $ s
      p f  = fromIntegral f / n
  in  negate . sum $ [p f * logBase 2 (p f) | f <- freq]

showF2 :: Double -> String
showF2 d = showFFloat (Just 2) d ""


-- ============================================================
--  SCORE -> TIER
-- ============================================================

scoreToTier :: Int -> ThreatTier
scoreToTier s
  | s == 0    = SAFE
  | s <= 15   = LOW
  | s <= 35   = MED
  | s <= 65   = HIGH_
  | otherwise = CRIT_

tierLabel :: ThreatTier -> String
tierLabel SAFE  = "SAFE"
tierLabel LOW   = "LOW"
tierLabel MED   = "MED"
tierLabel HIGH_ = "HIGH"
tierLabel CRIT_ = "CRIT"

sevLabel :: Severity -> String
sevLabel Pass = "PASS"
sevLabel Low  = "LOW"
sevLabel Med  = "MED"
sevLabel High = "HIGH"
sevLabel Crit = "CRIT"


-- ============================================================
--  CORE ANALYSER
-- ============================================================

analyzeURL :: String -> Either String ScanResult
analyzeURL raw =
  case parseURL raw of
    Nothing -> Left ("Cannot parse URL: " ++ raw)
    Just (scheme, host, path, query) ->
      let tld    = getTLD host
          domain = getDomain host
          subs   = subdomainCount host
          ent    = shannonEntropy (takeWhile (/= '.') domain)
          flags  = concat
            [ [Flag "No HTTPS"              scheme               High 15 | scheme /= "https"]
            , [Flag "IP-based hostname"     host                 Crit 30 | isIPv4 host]
            , [Flag "Suspicious TLD"        ("." ++ tld)         High 20 | tld `elem` suspiciousTLDs]
            , let len = length raw
              in if len > 120 then [Flag "Very long URL" (show len ++ " chars") Med 15]
                 else if len > 75 then [Flag "Long URL" (show len ++ " chars") Low 8]
                 else []
            , [Flag "Excessive subdomains"  (show subs++" lvls") Med (10*(subs-2)) | subs > 2]
            , case brandInSubdomain host of
                Nothing -> []; Just b -> [Flag "Brand in subdomain" b Crit 25]
            , case checkTyposquat host of
                Nothing -> []; Just b -> [Flag "Typosquatting" ("Spoofs "++b) Crit 25]
            , case phishKeywordIn path query of
                Nothing -> []; Just kw -> [Flag "Phishing keyword" ("\""++kw++"\"") Med 12]
            , [Flag "High domain entropy"   (showF2 ent++" bits") Med 10 | ent > 3.8]
            , [Flag "URL shortener"         host                 Med 15 | isShortener host]
            , [Flag "@ symbol in URL"       "Credential inject"  Crit 20 | '@' `elem` raw]
            , [Flag "Double-slash redirect" (take 30 path)       Low  8  | "//" `isInfixOf` path]
            ]
          score = min 100 . sum $ map flagPts flags
      in  Right ScanResult
            { srRaw = raw, srScheme = scheme, srHost = host
            , srDomain = domain, srTLD = tld
            , srScore = score, srFlags = flags
            , srEntropy = ent, srTier = scoreToTier score }


-- ============================================================
--  JSON ENCODER  (hand-rolled, no aeson needed)
-- ============================================================

jsonStr :: String -> String
jsonStr s = "\"" ++ concatMap escape s ++ "\""
  where
    escape '"'  = "\\\""
    escape '\\' = "\\\\"
    escape c    = [c]

flagToJSON :: Flag -> String
flagToJSON f = "{\"name\":"   ++ jsonStr (flagName f)
            ++ ",\"detail\":" ++ jsonStr (flagDetail f)
            ++ ",\"sev\":"    ++ jsonStr (sevLabel (flagSev f))
            ++ ",\"pts\":"    ++ show (flagPts f) ++ "}"

resultToJSON :: ScanResult -> String
resultToJSON r =
  "{\"url\":"     ++ jsonStr (srRaw r)
  ++ ",\"host\":"    ++ jsonStr (srHost r)
  ++ ",\"domain\":"  ++ jsonStr (srDomain r)
  ++ ",\"tld\":"     ++ jsonStr (srTLD r)
  ++ ",\"scheme\":"  ++ jsonStr (srScheme r)
  ++ ",\"score\":"   ++ show (srScore r)
  ++ ",\"tier\":"    ++ jsonStr (tierLabel (srTier r))
  ++ ",\"entropy\":" ++ showF2 (srEntropy r)
  ++ ",\"flags\":["  ++ intercalate "," (map flagToJSON (srFlags r)) ++ "]}"

errorToJSON :: String -> String
errorToJSON msg = "{\"error\":" ++ jsonStr msg ++ "}"


-- ============================================================
--  MINIMAL HTTP SERVER  (raw sockets, no warp needed)
-- ============================================================

-- Extract URL param from GET /scan?url=<encoded>
extractURLParam :: String -> Maybe String
extractURLParam req =
  case breakOn "GET /scan?url=" req of
    Nothing         -> Nothing
    Just (_, rest)  ->
      let raw = takeWhile (\c -> c /= ' ' && c /= '\r' && c /= '\n') rest
      in  Just (urlDecode raw)

-- Simple URL decoder (%XX → char)
urlDecode :: String -> String
urlDecode [] = []
urlDecode ('+':rest) = ' ' : urlDecode rest
urlDecode ('%':a:b:rest)
  | isHexDigit a && isHexDigit b =
      toEnum (hexVal a * 16 + hexVal b) : urlDecode rest
urlDecode (c:rest) = c : urlDecode rest

isHexDigit :: Char -> Bool
isHexDigit c = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')

hexVal :: Char -> Int
hexVal c
  | c >= '0' && c <= '9' = fromEnum c - fromEnum '0'
  | c >= 'a' && c <= 'f' = fromEnum c - fromEnum 'a' + 10
  | c >= 'A' && c <= 'F' = fromEnum c - fromEnum 'A' + 10
  | otherwise             = 0

httpResponse :: String -> String -> String
httpResponse status body =
  "HTTP/1.1 " ++ status ++ "\r\n"
  ++ "Content-Type: application/json\r\n"
  ++ "Access-Control-Allow-Origin: *\r\n"
  ++ "Access-Control-Allow-Methods: GET, OPTIONS\r\n"
  ++ "Access-Control-Allow-Headers: Content-Type\r\n"
  ++ "Content-Length: " ++ show (length body) ++ "\r\n"
  ++ "Connection: close\r\n"
  ++ "\r\n"
  ++ body

handleRequest :: String -> String
handleRequest req
  | "OPTIONS" `isPrefixOf` req =
      httpResponse "204 No Content" ""
  | "GET /scan" `isInfixOf` req =
      case extractURLParam req of
        Nothing  -> httpResponse "400 Bad Request" (errorToJSON "Missing url parameter")
        Just url ->
          case analyzeURL url of
            Left  err -> httpResponse "400 Bad Request" (errorToJSON err)
            Right res -> httpResponse "200 OK" (resultToJSON res)
  | "GET /health" `isInfixOf` req =
      httpResponse "200 OK" "{\"status\":\"ok\",\"engine\":\"Haskell\"}"
  | otherwise =
      httpResponse "404 Not Found" (errorToJSON "Not found")

recvAll :: Socket -> IO String
recvAll sock = do
  result <- try (recv sock 4096) :: IO (Either SomeException String)
  case result of
    Left  _   -> return ""
    Right msg -> return msg

serveForever :: Socket -> IO ()
serveForever listenSock = forever $ do
  (conn, _) <- accept listenSock
  request   <- recvAll conn
  let response = handleRequest request
  void $ try (sendAll conn response) :: IO (Either SomeException ())
  close conn

main :: IO ()
main = do
  hSetBuffering stdout LineBuffering
  let port = "5050"
  putStrLn "╔══════════════════════════════════════════╗"
  putStrLn "║  PhishGuard — Haskell Backend Server     ║"
  putStrLn "╠══════════════════════════════════════════╣"
  putStrLn $ "║  Listening on http://localhost:" ++ port ++ "       ║"
  putStrLn "║  Open phishguard.html in your browser   ║"
  putStrLn "║  Press Ctrl+C to stop                   ║"
  putStrLn "╚══════════════════════════════════════════╝"
  addr <- resolve port
  sock <- open addr
  serveForever sock
  where
    resolve port = do
      let hints = defaultHints { addrFlags = [AI_PASSIVE], addrSocketType = Stream }
      head <$> getAddrInfo (Just hints) Nothing (Just port)
    open addr = do
      sock <- socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr)
      setSocketOption sock ReuseAddr 1
      bind sock (addrAddress addr)
      listen sock 10
      return sock

-- Compatibility shim for sendAll with String
sendAll :: Socket -> String -> IO ()
sendAll sock msg = void $ send sock msg
