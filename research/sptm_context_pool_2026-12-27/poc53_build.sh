#!/bin/zsh
set -e
cd /tmp/sptm_parallel/poc53
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
CXX=$(xcrun --sdk iphoneos --find clang++)
ID="40235132A811310D9D3B141A64E7F6F47B208DDC"
COMMON=(-fobjc-arc -std=c++17 -arch arm64e -isysroot "$SDK" -miphoneos-version-min=26.0 -O1 -fno-exceptions -fno-rtti -I/tmp/sptm_parallel/probe_oracle)
$CXX -c "${COMMON[@]}" main.mm -o main.o
$CXX -c "${COMMON[@]}" /tmp/sptm_parallel/probe_oracle/stale_tlb_oracle.mm -o oracle.o
$CXX -c "${COMMON[@]}" -I/tmp/sptm_parallel/steal_gart /tmp/sptm_parallel/steal_gart/mtl_multi_gart.mm -o mmulti.o
$CXX -arch arm64e -isysroot "$SDK" -miphoneos-version-min=26.0 main.o oracle.o mmulti.o -framework Foundation -framework UIKit -framework IOKit -framework Metal -o Poc53.app/DevProbe
codesign --force --sign "$ID" --identifier "com.example.devprobe" --entitlements ent.plist --generate-entitlement-der Poc53.app
codesign --verify --deep --strict Poc53.app
echo "BUILD OK"
