// This package contains no signer: it only says where the real one comes from.
throw new Error(
  "tee-signer is not distributed through npm. It is a policy-enforcing SGX signer for BTCPay Server, written in Rust " +
  "(https://github.com/postcryptum-research/tee-signer); its core library is on crates.io as tee-signer."
);
