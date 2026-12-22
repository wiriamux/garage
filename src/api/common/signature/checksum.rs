use std::convert::TryInto;

use base64::prelude::*;
use crc_fast::{CrcAlgorithm, Digest as CrcDigest};
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;

use http::{HeaderMap, HeaderName, HeaderValue};

use super::*;
use crate::common_error::CommonError;

pub use garage_model::s3::object_table::{ChecksumAlgorithm, ChecksumType, ChecksumValue};

pub const CONTENT_MD5: HeaderName = HeaderName::from_static("content-md5");

pub const X_AMZ_CHECKSUM_ALGORITHM: HeaderName =
	HeaderName::from_static("x-amz-checksum-algorithm");
pub const X_AMZ_CHECKSUM_MODE: HeaderName = HeaderName::from_static("x-amz-checksum-mode");
pub const X_AMZ_CHECKSUM_TYPE: HeaderName = HeaderName::from_static("x-amz-checksum-type");
pub const X_AMZ_CHECKSUM_CRC32: HeaderName = HeaderName::from_static("x-amz-checksum-crc32");
pub const X_AMZ_CHECKSUM_CRC32C: HeaderName = HeaderName::from_static("x-amz-checksum-crc32c");
pub const X_AMZ_CHECKSUM_CRC64NVME: HeaderName =
	HeaderName::from_static("x-amz-checksum-crc64nvme");
pub const X_AMZ_CHECKSUM_SHA1: HeaderName = HeaderName::from_static("x-amz-checksum-sha1");
pub const X_AMZ_CHECKSUM_SHA256: HeaderName = HeaderName::from_static("x-amz-checksum-sha256");
pub const X_AMZ_CHECKSUM_BLAKE3: HeaderName = HeaderName::from_static("x-amz-checksum-blake3");

// Values for x-amz-checksum-type
pub const COMPOSITE: &str = "COMPOSITE";
pub const FULL_OBJECT: &str = "FULL_OBJECT";

pub type Crc32Checksum = [u8; 4];
pub type Crc32cChecksum = [u8; 4];
pub type Crc64NvmeChecksum = [u8; 8];
pub type Md5Checksum = [u8; 16];
pub type Sha1Checksum = [u8; 20];
pub type Sha256Checksum = [u8; 32];
pub type Blake3Checksum = [u8; 32];

// -- MAP OF CRC ALGORITHMS :
// CRC32        -> CrcAlgorithm::Crc32IsoHdlc
// CRC32C       -> CrcAlgorithm::Crc32Iscsi
// CRC64NVME    -> CrcAlgorithm::Crc64Nvme

pub fn new_crc32() -> CrcDigest {
	CrcDigest::new(CrcAlgorithm::Crc32IsoHdlc)
}
pub fn new_crc32c() -> CrcDigest {
	CrcDigest::new(CrcAlgorithm::Crc32Iscsi)
}
pub fn new_crc64nvme() -> CrcDigest {
	CrcDigest::new(CrcAlgorithm::Crc64Nvme)
}

#[derive(Debug, Default, Clone)]
pub struct ExpectedChecksums {
	// base64-encoded md5 (content-md5 header)
	pub md5: Option<String>,
	// content_sha256 (as a Hash / FixedBytes32)
	pub sha256: Option<Hash>,
	// primary extra x-amz-checksum-* header
	pub extra: Option<ChecksumValue>,
	// all extra x-amz-checksum-* headers (for multi-hash verification)
	pub extras: Vec<ChecksumValue>,
	// additional algorithms to compute even without an expected value
	pub compute_algos: Vec<ChecksumAlgorithm>,
}

impl ExpectedChecksums {
	/// Return all expected `x-amz-checksum-*` values (`extra` and `extras`),
	/// deduplicated by algorithm.
	pub fn all_expected_extras(&self) -> Vec<ChecksumValue> {
		let mut out = Vec::new();
		if let Some(c) = self.extra {
			out.push(c);
		}
		for c in &self.extras {
			if !out
				.iter()
				.any(|existing| existing.algorithm() == c.algorithm())
			{
				out.push(*c);
			}
		}
		out
	}
}

#[derive(Default)]
pub struct Checksummer {
	pub crc32: Option<CrcDigest>,
	pub crc32c: Option<CrcDigest>,
	pub crc64nvme: Option<CrcDigest>,
	pub md5: Option<Md5>,
	pub sha1: Option<Sha1>,
	pub sha256: Option<Sha256>,
	pub blake3: Option<blake3::Hasher>,
}

#[derive(Default)]
pub struct Checksums {
	pub crc32: Option<Crc32Checksum>,
	pub crc32c: Option<Crc32cChecksum>,
	pub crc64nvme: Option<Crc64NvmeChecksum>,
	pub md5: Option<Md5Checksum>,
	pub sha1: Option<Sha1Checksum>,
	pub sha256: Option<Sha256Checksum>,
	pub blake3: Option<Blake3Checksum>,
}

impl Checksummer {
	pub fn new() -> Self {
		Default::default()
	}

	pub fn init(expected: &ExpectedChecksums, add_md5: bool) -> Self {
		let mut ret = Self::new();
		ret.add_expected(expected);
		if add_md5 {
			ret.add_md5();
		}
		ret
	}

	pub fn add_md5(&mut self) {
		self.md5 = Some(Md5::new());
	}

	pub fn add_expected(&mut self, expected: &ExpectedChecksums) {
		if expected.md5.is_some() {
			self.md5.get_or_insert_with(Md5::new);
		}
		if expected.sha256.is_some() {
			self.sha256.get_or_insert_with(Sha256::new);
		}
		for extra in expected.all_expected_extras() {
			self.add_algorithm_mut(extra.algorithm());
		}
		for &algo in &expected.compute_algos {
			self.add_algorithm_mut(algo);
		}
	}

	pub fn add_algorithm_mut(&mut self, algo: ChecksumAlgorithm) {
		match algo {
			ChecksumAlgorithm::Crc32 => {
				self.crc32.get_or_insert_with(new_crc32);
			}
			ChecksumAlgorithm::Crc32c => {
				self.crc32c.get_or_insert_with(new_crc32c);
			}
			ChecksumAlgorithm::Crc64Nvme => {
				self.crc64nvme.get_or_insert_with(new_crc64nvme);
			}
			ChecksumAlgorithm::Sha1 => {
				self.sha1.get_or_insert_with(Sha1::new);
			}
			ChecksumAlgorithm::Sha256 => {
				self.sha256.get_or_insert_with(Sha256::new);
			}
			ChecksumAlgorithm::Blake3 => {
				self.blake3.get_or_insert_with(blake3::Hasher::new);
			}
		}
	}

	pub fn add_algorithm(mut self, algo: Option<ChecksumAlgorithm>) -> Self {
		if let Some(algo) = algo {
			self.add_algorithm_mut(algo);
		}
		self
	}

	pub fn add_algorithms(mut self, algos: &[ChecksumAlgorithm]) -> Self {
		for &algo in algos {
			self.add_algorithm_mut(algo);
		}
		self
	}

	pub fn update(&mut self, bytes: &[u8]) {
		if let Some(crc32) = &mut self.crc32 {
			crc32.update(bytes);
		}
		if let Some(crc32c) = &mut self.crc32c {
			crc32c.update(bytes);
		}
		if let Some(crc64nvme) = &mut self.crc64nvme {
			crc64nvme.update(bytes);
		}
		if let Some(md5) = &mut self.md5 {
			md5.update(bytes);
		}
		if let Some(sha1) = &mut self.sha1 {
			sha1.update(bytes);
		}
		if let Some(sha256) = &mut self.sha256 {
			sha256.update(bytes);
		}
		if let Some(blake3) = &mut self.blake3 {
			blake3.update(bytes);
		}
	}

	pub fn finalize(self) -> Checksums {
		Checksums {
			crc32: self.crc32.map(|x| u32::to_be_bytes(x.finalize() as u32)),
			crc32c: self.crc32c.map(|x| u32::to_be_bytes(x.finalize() as u32)),
			crc64nvme: self.crc64nvme.map(|x| u64::to_be_bytes(x.finalize())),
			md5: self.md5.map(|x| x.finalize()[..].try_into().unwrap()),
			sha1: self.sha1.map(|x| x.finalize()[..].try_into().unwrap()),
			sha256: self.sha256.map(|x| x.finalize()[..].try_into().unwrap()),
			blake3: self.blake3.map(|x| *x.finalize().as_bytes()),
		}
	}
}

impl Checksums {
	pub fn verify(&self, expected: &ExpectedChecksums) -> Result<(), Error> {
		if let Some(expected_md5) = &expected.md5 {
			let Ok(expected_md5) = BASE64_STANDARD.decode(expected_md5.trim_matches('"')) else {
				return Err(Error::InvalidDigest(
					"The Content-MD5 or checksum value that you specified is not valid.".into(),
				));
			};
			match self.md5 {
				Some(md5) if md5 == expected_md5.as_slice() => (),
				_ => {
					return Err(Error::BadDigest(
						"The Content-MD5 you specified did not match what we received.".into(),
					))
				}
			}
		}
		if let Some(expected_sha256) = &expected.sha256 {
			match self.sha256 {
				Some(sha256) if &sha256[..] == expected_sha256.as_slice() => (),
				_ => {
					return Err(Error::InvalidDigest(
						"SHA256 checksum verification failed (from x-amz-content-sha256)".into(),
					))
				}
			}
		}
		for extra in expected.all_expected_extras() {
			let algo = extra.algorithm();
			let calculated = self.extract(Some(algo))?;
			if calculated != Some(extra) {
				return Err(Error::BadDigest(format!(
					"Failed to validate checksum for algorithm {:?}",
					algo
				)));
			}
		}
		Ok(())
	}

	pub fn extract_many(&self, algos: &[ChecksumAlgorithm]) -> Result<Vec<ChecksumValue>, Error> {
		let mut out = Vec::new();
		for &algo in algos {
			if !out.iter().any(|c: &ChecksumValue| c.algorithm() == algo) {
				if let Some(val) = self.extract(Some(algo))? {
					out.push(val);
				}
			}
		}
		Ok(out)
	}

	pub fn extract(&self, algo: Option<ChecksumAlgorithm>) -> Result<Option<ChecksumValue>, Error> {
		Ok(match algo {
			None => None,
			Some(ChecksumAlgorithm::Crc32) => {
				Some(ChecksumValue::Crc32(self.crc32.ok_or_else(|| {
					CommonError::BadRequest(
						"Requested checksum verification without providing checksum".to_string(),
					)
				})?))
			}
			Some(ChecksumAlgorithm::Crc32c) => {
				Some(ChecksumValue::Crc32c(self.crc32c.ok_or_else(|| {
					CommonError::BadRequest(
						"Requested checksum verification without providing checksum".to_string(),
					)
				})?))
			}
			Some(ChecksumAlgorithm::Crc64Nvme) => Some(ChecksumValue::Crc64Nvme(
				self.crc64nvme.ok_or_else(|| {
					CommonError::BadRequest(
						"Requested checksum verification without providing checksum".to_string(),
					)
				})?,
			)),
			Some(ChecksumAlgorithm::Sha1) => {
				Some(ChecksumValue::Sha1(self.sha1.ok_or_else(|| {
					CommonError::BadRequest(
						"Requested checksum verification without providing checksum".to_string(),
					)
				})?))
			}
			Some(ChecksumAlgorithm::Sha256) => {
				Some(ChecksumValue::Sha256(self.sha256.ok_or_else(|| {
					CommonError::BadRequest(
						"Requested checksum verification without providing checksum".to_string(),
					)
				})?))
			}
			Some(ChecksumAlgorithm::Blake3) => {
				Some(ChecksumValue::Blake3(self.blake3.ok_or_else(|| {
					CommonError::BadRequest(
						"Requested checksum verification without providing checksum".to_string(),
					)
				})?))
			}
		})
	}
}

// ----

/// String value for the x-amz-checksum-algorithm response header
pub fn checksum_algorithm_str(algo: ChecksumAlgorithm) -> &'static str {
	match algo {
		ChecksumAlgorithm::Crc32 => "CRC32",
		ChecksumAlgorithm::Crc32c => "CRC32C",
		ChecksumAlgorithm::Crc64Nvme => "CRC64NVME",
		ChecksumAlgorithm::Sha1 => "SHA1",
		ChecksumAlgorithm::Sha256 => "SHA256",
		ChecksumAlgorithm::Blake3 => "BLAKE3",
	}
}

pub fn parse_checksum_algorithm(algo: &str) -> Result<ChecksumAlgorithm, Error> {
	match algo {
		"CRC32" => Ok(ChecksumAlgorithm::Crc32),
		"CRC32C" => Ok(ChecksumAlgorithm::Crc32c),
		"CRC64NVME" => Ok(ChecksumAlgorithm::Crc64Nvme),
		"SHA1" => Ok(ChecksumAlgorithm::Sha1),
		"SHA256" => Ok(ChecksumAlgorithm::Sha256),
		"BLAKE3" => Ok(ChecksumAlgorithm::Blake3),
		_ => Err(Error::bad_request("invalid checksum algorithm")),
	}
}

/// Extract the value of the x-amz-checksum-algorithm header
pub fn request_checksum_algorithm(
	headers: &HeaderMap<HeaderValue>,
) -> Result<Option<ChecksumAlgorithm>, Error> {
	match headers.get(X_AMZ_CHECKSUM_ALGORITHM) {
		None => Ok(None),
		Some(x) => parse_checksum_algorithm(x.to_str()?).map(Some),
	}
}

pub fn request_trailer_checksum_algorithm(
	headers: &HeaderMap<HeaderValue>,
) -> Result<Option<ChecksumAlgorithm>, Error> {
	match headers.get(X_AMZ_TRAILER).map(|x| x.to_str()).transpose()? {
		None => Ok(None),
		Some(x) if x == X_AMZ_CHECKSUM_CRC32 => Ok(Some(ChecksumAlgorithm::Crc32)),
		Some(x) if x == X_AMZ_CHECKSUM_CRC32C => Ok(Some(ChecksumAlgorithm::Crc32c)),
		Some(x) if x == X_AMZ_CHECKSUM_CRC64NVME => Ok(Some(ChecksumAlgorithm::Crc64Nvme)),
		Some(x) if x == X_AMZ_CHECKSUM_SHA1 => Ok(Some(ChecksumAlgorithm::Sha1)),
		Some(x) if x == X_AMZ_CHECKSUM_SHA256 => Ok(Some(ChecksumAlgorithm::Sha256)),
		Some(x) if x == X_AMZ_CHECKSUM_BLAKE3 => Ok(Some(ChecksumAlgorithm::Blake3)),
		_ => Err(Error::bad_request("invalid checksum algorithm")),
	}
}

/// Whether this header carries a checksum value to verify the body against
pub fn is_checksum_value_header(name: &HeaderName) -> bool {
	[
		X_AMZ_CHECKSUM_CRC32,
		X_AMZ_CHECKSUM_CRC32C,
		X_AMZ_CHECKSUM_CRC64NVME,
		X_AMZ_CHECKSUM_SHA1,
		X_AMZ_CHECKSUM_SHA256,
		X_AMZ_CHECKSUM_BLAKE3,
	]
	.contains(name)
}

/// Extract all `x-amz-checksum-*` header values present in `headers`.
pub fn request_checksum_values(
	headers: &HeaderMap<HeaderValue>,
) -> Result<Vec<ChecksumValue>, Error> {
	let mut ret = vec![];

	if headers.contains_key(X_AMZ_CHECKSUM_CRC32) {
		ret.push(extract_checksum_value(headers, ChecksumAlgorithm::Crc32)?);
	}
	if headers.contains_key(X_AMZ_CHECKSUM_CRC32C) {
		ret.push(extract_checksum_value(headers, ChecksumAlgorithm::Crc32c)?);
	}
	if headers.contains_key(X_AMZ_CHECKSUM_CRC64NVME) {
		ret.push(extract_checksum_value(
			headers,
			ChecksumAlgorithm::Crc64Nvme,
		)?);
	}
	if headers.contains_key(X_AMZ_CHECKSUM_SHA1) {
		ret.push(extract_checksum_value(headers, ChecksumAlgorithm::Sha1)?);
	}
	if headers.contains_key(X_AMZ_CHECKSUM_SHA256) {
		ret.push(extract_checksum_value(headers, ChecksumAlgorithm::Sha256)?);
	}
	if headers.contains_key(X_AMZ_CHECKSUM_BLAKE3) {
		ret.push(extract_checksum_value(headers, ChecksumAlgorithm::Blake3)?);
	}

	Ok(ret)
}

/// Extract the value of any of the x-amz-checksum-* headers (rejects multiple)
pub fn request_checksum_value(
	headers: &HeaderMap<HeaderValue>,
) -> Result<Option<ChecksumValue>, Error> {
	let mut ret = request_checksum_values(headers)?;

	if ret.len() > 1 {
		return Err(Error::bad_request(
			"multiple x-amz-checksum-* headers given",
		));
	}
	Ok(ret.pop())
}

/// Checks for the presence of x-amz-checksum-algorithm
/// if so extract the corresponding x-amz-checksum-* value
pub fn extract_checksum_value(
	headers: &HeaderMap<HeaderValue>,
	algo: ChecksumAlgorithm,
) -> Result<ChecksumValue, Error> {
	match algo {
		ChecksumAlgorithm::Crc32 => {
			let crc32 = headers
				.get(X_AMZ_CHECKSUM_CRC32)
				.and_then(|x| BASE64_STANDARD.decode(x).ok())
				.and_then(|x| x.try_into().ok())
				.ok_or_bad_request("invalid x-amz-checksum-crc32 header")?;
			Ok(ChecksumValue::Crc32(crc32))
		}
		ChecksumAlgorithm::Crc32c => {
			let crc32c = headers
				.get(X_AMZ_CHECKSUM_CRC32C)
				.and_then(|x| BASE64_STANDARD.decode(x).ok())
				.and_then(|x| x.try_into().ok())
				.ok_or_bad_request("invalid x-amz-checksum-crc32c header")?;
			Ok(ChecksumValue::Crc32c(crc32c))
		}
		ChecksumAlgorithm::Crc64Nvme => {
			let crc64nvme = headers
				.get(X_AMZ_CHECKSUM_CRC64NVME)
				.and_then(|x| BASE64_STANDARD.decode(x).ok())
				.and_then(|x| x.try_into().ok())
				.ok_or_bad_request("invalid x-amz-checksum-crc64nvme header")?;
			Ok(ChecksumValue::Crc64Nvme(crc64nvme))
		}
		ChecksumAlgorithm::Sha1 => {
			let sha1 = headers
				.get(X_AMZ_CHECKSUM_SHA1)
				.and_then(|x| BASE64_STANDARD.decode(x).ok())
				.and_then(|x| x.try_into().ok())
				.ok_or_bad_request("invalid x-amz-checksum-sha1 header")?;
			Ok(ChecksumValue::Sha1(sha1))
		}
		ChecksumAlgorithm::Sha256 => {
			let sha256 = headers
				.get(X_AMZ_CHECKSUM_SHA256)
				.and_then(|x| BASE64_STANDARD.decode(x).ok())
				.and_then(|x| x.try_into().ok())
				.ok_or_bad_request("invalid x-amz-checksum-sha256 header")?;
			Ok(ChecksumValue::Sha256(sha256))
		}
		ChecksumAlgorithm::Blake3 => {
			let blake3 = headers
				.get(X_AMZ_CHECKSUM_BLAKE3)
				.and_then(|x| BASE64_STANDARD.decode(x).ok())
				.and_then(|x| x.try_into().ok())
				.ok_or_bad_request("invalid x-amz-checksum-blake3 header")?;
			Ok(ChecksumValue::Blake3(blake3))
		}
	}
}

/// Base64 checksum, with a -N suffix for composite checksums (same as AWS S3)
pub fn encode_checksum_value(value: &[u8], composite_part_count: Option<u64>) -> String {
	let b64 = BASE64_STANDARD.encode(value);
	match composite_part_count {
		Some(n) => format!("{}-{}", b64, n),
		None => b64,
	}
}

pub fn add_checksum_response_headers(
	checksum: &Option<ChecksumValue>,
	checksum_type: Option<ChecksumType>,
	composite_part_count: Option<u64>,
	resp: http::response::Builder,
) -> Result<http::response::Builder, Error> {
	match checksum {
		Some(c) => {
			add_multi_checksum_response_headers(&[*c], checksum_type, composite_part_count, resp)
		}
		None => add_multi_checksum_response_headers(&[], checksum_type, composite_part_count, resp),
	}
}

pub fn add_multi_checksum_response_headers(
	checksums: &[ChecksumValue],
	checksum_type: Option<ChecksumType>,
	composite_part_count: Option<u64>,
	mut resp: http::response::Builder,
) -> Result<http::response::Builder, Error> {
	let part_count = match (checksum_type, composite_part_count) {
		(Some(ChecksumType::Composite), Some(n)) => Some(n),
		(Some(ChecksumType::Composite), None) => {
			return Err(Error::internal_error(
				"composite checksum without part count",
			));
		}
		(_, Some(_)) => {
			return Err(Error::internal_error(
				"part count given for non-composite checksum",
			));
		}
		(_, None) => None,
	};
	for checksum in checksums {
		match checksum {
			ChecksumValue::Crc32(crc32) => {
				resp = resp.header(
					X_AMZ_CHECKSUM_CRC32,
					encode_checksum_value(crc32, part_count),
				);
			}
			ChecksumValue::Crc32c(crc32c) => {
				resp = resp.header(
					X_AMZ_CHECKSUM_CRC32C,
					encode_checksum_value(crc32c, part_count),
				);
			}
			ChecksumValue::Crc64Nvme(crc64nvme) => {
				resp = resp.header(
					X_AMZ_CHECKSUM_CRC64NVME,
					encode_checksum_value(crc64nvme, part_count),
				);
			}
			ChecksumValue::Sha1(sha1) => {
				resp = resp.header(X_AMZ_CHECKSUM_SHA1, encode_checksum_value(sha1, part_count));
			}
			ChecksumValue::Sha256(sha256) => {
				resp = resp.header(
					X_AMZ_CHECKSUM_SHA256,
					encode_checksum_value(sha256, part_count),
				);
			}
			ChecksumValue::Blake3(blake3) => {
				resp = resp.header(
					X_AMZ_CHECKSUM_BLAKE3,
					encode_checksum_value(blake3, part_count),
				);
			}
		}
	}
	match checksum_type {
		Some(ChecksumType::Composite) => {
			resp = resp.header(X_AMZ_CHECKSUM_TYPE, COMPOSITE);
		}
		Some(ChecksumType::FullObject) => {
			resp = resp.header(X_AMZ_CHECKSUM_TYPE, FULL_OBJECT);
		}
		None => (),
	}
	Ok(resp)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn sha1_header(
		checksum_type: Option<ChecksumType>,
		part_count: Option<u64>,
	) -> Result<String, Error> {
		let resp = add_checksum_response_headers(
			&Some(ChecksumValue::Sha1([0u8; 20])),
			checksum_type,
			part_count,
			http::response::Builder::new(),
		)?;
		Ok(resp.headers_ref().unwrap()[X_AMZ_CHECKSUM_SHA1]
			.to_str()
			.unwrap()
			.to_string())
	}

	#[test]
	fn composite_checksum_has_part_count_suffix() {
		let b64 = BASE64_STANDARD.encode([0u8; 20]);
		assert_eq!(
			sha1_header(Some(ChecksumType::Composite), Some(3)).unwrap(),
			format!("{}-3", b64)
		);
		assert_eq!(
			sha1_header(Some(ChecksumType::FullObject), None).unwrap(),
			b64
		);
		assert_eq!(sha1_header(None, None).unwrap(), b64);
	}

	#[test]
	fn inconsistent_composite_part_count_is_an_error() {
		assert!(sha1_header(Some(ChecksumType::Composite), None).is_err());
		assert!(sha1_header(Some(ChecksumType::FullObject), Some(3)).is_err());
		assert!(sha1_header(None, Some(3)).is_err());
	}

	#[test]
	fn only_value_headers_are_checksum_value_headers() {
		assert!(is_checksum_value_header(&X_AMZ_CHECKSUM_CRC32));
		assert!(is_checksum_value_header(&X_AMZ_CHECKSUM_SHA256));
		assert!(is_checksum_value_header(&X_AMZ_CHECKSUM_BLAKE3));
		assert!(!is_checksum_value_header(&X_AMZ_CHECKSUM_MODE));
		assert!(!is_checksum_value_header(&X_AMZ_CHECKSUM_ALGORITHM));
		assert!(!is_checksum_value_header(&X_AMZ_CHECKSUM_TYPE));
	}

	#[test]
	fn blake3_parse_and_multi_hash_verify() {
		assert_eq!(
			parse_checksum_algorithm("BLAKE3").unwrap(),
			ChecksumAlgorithm::Blake3
		);
		assert_eq!(checksum_algorithm_str(ChecksumAlgorithm::Blake3), "BLAKE3");

		let payload = b"hello multi-hash world";
		let sha1: [u8; 20] = Sha1::digest(payload).into();
		let sha256: [u8; 32] = Sha256::digest(payload).into();
		let b3: [u8; 32] = *blake3::hash(payload).as_bytes();

		let mut headers = HeaderMap::new();
		headers.insert(
			X_AMZ_CHECKSUM_SHA1,
			BASE64_STANDARD.encode(sha1).parse().unwrap(),
		);
		headers.insert(
			X_AMZ_CHECKSUM_SHA256,
			BASE64_STANDARD.encode(sha256).parse().unwrap(),
		);
		headers.insert(
			X_AMZ_CHECKSUM_BLAKE3,
			BASE64_STANDARD.encode(b3).parse().unwrap(),
		);

		let vals = request_checksum_values(&headers).unwrap();
		assert_eq!(vals.len(), 3);
		assert!(request_checksum_value(&headers).is_err());

		let expected = ExpectedChecksums {
			extra: vals.first().copied(),
			extras: vals.clone(),
			..Default::default()
		};
		let mut checksummer = Checksummer::init(&expected, false);
		checksummer.update(payload);
		let checksums = checksummer.finalize();
		assert!(checksums.verify(&expected).is_ok());

		// Mismatch on one of the digests fails closed with BadDigest
		let mut bad_expected = expected.clone();
		bad_expected.extras[2] = ChecksumValue::Blake3([0xff; 32]);
		let err = checksums.verify(&bad_expected).unwrap_err();
		assert!(matches!(err, Error::BadDigest(_)));
	}
}
