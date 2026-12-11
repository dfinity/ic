use crate::DirectAuthenticationScheme::{CanisterSignature, UserKeyPair};
use ic_canister_client_sender::{Ed25519KeyPair, ed25519_public_key_to_der};
use ic_certification_test_utils::{generate_root_of_trust, serialize_to_cbor};
use ic_crypto_iccsa_test_utils::CanisterState;
use ic_crypto_internal_threshold_sig_bls12381::types::SecretKeyBytes;
use ic_crypto_tree_hash::Path;
use ic_types::crypto::threshold_sig::ThresholdSigPublicKey;
use ic_types::crypto::{CanisterSig, Signable};
use ic_types::messages::{
    Blob, Delegation, DelegationPermissions, HttpCallContent, HttpCanisterUpdate, HttpQueryContent,
    HttpReadState, HttpReadStateContent, HttpRequest, HttpRequestEnvelope, HttpUserQuery,
    MessageId, Query, RawSignedSenderInfo, ReadState, SignedDelegation, SignedIngressContent,
    WebAuthnSignature,
};
use ic_types::time::GENESIS;
use ic_types::{CanisterId, PrincipalId, Time};
use rand::{CryptoRng, Rng};
use simple_asn1::OID;
use std::convert::identity;
use std::fmt::{Debug, Formatter};
use strum_macros::EnumCount;

#[cfg(test)]
mod tests;

const ANONYMOUS_SENDER: u8 = 0x04;
pub const CANISTER_ID_SIGNER: CanisterId = CanisterId::from_u64(1185);
pub const CANISTER_SIGNATURE_SEED: [u8; 1] = [42];
pub const CURRENT_TIME: Time = GENESIS;

pub type HttpRequestBuilder<C> = HttpRequestBuilderGeneric<C, AuthenticationScheme>;
pub struct HttpRequestBuilderGeneric<C, T> {
    content: C,
    authentication: T,
    overwrite_sender: Box<dyn FnOnce(Blob) -> Blob>,
    overwrite_sender_public_key: Box<dyn FnOnce(Option<Blob>) -> Option<Blob>>,
    overwrite_sender_signature: Box<dyn FnOnce(Option<Blob>) -> Option<Blob>>,
    #[allow(clippy::type_complexity)]
    overwrite_sender_delegations:
        Box<dyn FnOnce(Option<Vec<SignedDelegation>>) -> Option<Vec<SignedDelegation>>>,
}

impl HttpRequestBuilderGeneric<HttpCanisterUpdate, AuthenticationScheme> {
    pub fn new_update_call() -> Self {
        HttpRequestBuilderGeneric {
            content: dummy_call_request_content(),
            authentication: AuthenticationScheme::Anonymous,
            overwrite_sender: Box::new(identity),
            overwrite_sender_public_key: Box::new(identity),
            overwrite_sender_signature: Box::new(identity),
            overwrite_sender_delegations: Box::new(identity),
        }
    }
}

impl HttpRequestBuilderGeneric<HttpUserQuery, AuthenticationScheme> {
    pub fn new_query() -> Self {
        HttpRequestBuilderGeneric {
            content: dummy_query_call_request_content(),
            authentication: AuthenticationScheme::Anonymous,
            overwrite_sender: Box::new(identity),
            overwrite_sender_public_key: Box::new(identity),
            overwrite_sender_signature: Box::new(identity),
            overwrite_sender_delegations: Box::new(identity),
        }
    }
}

impl HttpRequestBuilderGeneric<HttpReadState, AuthenticationScheme> {
    pub fn new_read_state() -> Self {
        HttpRequestBuilderGeneric {
            content: dummy_read_state_request_content(),
            authentication: AuthenticationScheme::Anonymous,
            overwrite_sender: Box::new(identity),
            overwrite_sender_public_key: Box::new(identity),
            overwrite_sender_signature: Box::new(identity),
            overwrite_sender_delegations: Box::new(identity),
        }
    }
}

impl<C: Debug, T: Debug> Debug for HttpRequestBuilderGeneric<C, T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HttpRequestBuilder {{ content: {:?}, authentication: {:?} }}",
            self.content, self.authentication
        )
    }
}

fn dummy_call_request_content() -> HttpCanisterUpdate {
    HttpCanisterUpdate {
        canister_id: Blob(vec![42; 8]),
        method_name: "some_method".to_string(),
        arg: Default::default(),
        sender: Default::default(),
        ingress_expiry: 0,
        nonce: None,
        sender_info: None,
    }
}

fn dummy_query_call_request_content() -> HttpUserQuery {
    HttpUserQuery {
        canister_id: Blob(vec![42; 8]),
        method_name: "some_method".to_string(),
        arg: Default::default(),
        sender: Default::default(),
        ingress_expiry: 0,
        nonce: None,
        sender_info: None,
    }
}

fn dummy_read_state_request_content() -> HttpReadState {
    HttpReadState {
        sender: Default::default(),
        paths: vec![],
        ingress_expiry: 0,
        nonce: None,
    }
}

impl<C, T: HttpRequestEnvelopeFactory> HttpRequestBuilderGeneric<C, T> {
    pub fn with_authentication<U: HttpRequestEnvelopeFactory>(
        self,
        authentication: U,
    ) -> HttpRequestBuilderGeneric<C, U> {
        HttpRequestBuilderGeneric {
            content: self.content,
            authentication,
            overwrite_sender: self.overwrite_sender,
            overwrite_sender_public_key: self.overwrite_sender_public_key,
            overwrite_sender_signature: self.overwrite_sender_signature,
            overwrite_sender_delegations: self.overwrite_sender_delegations,
        }
    }

    pub fn with_authentication_sender(mut self, new_sender: Blob) -> Self {
        self.overwrite_sender = Box::new(|_old_sender| new_sender);
        self
    }

    pub fn with_authentication_sender_being_anonymous(self) -> Self {
        self.with_authentication_sender(Blob(vec![ANONYMOUS_SENDER]))
    }

    pub fn with_authentication_sender_public_key(mut self, new_public_key: Option<Blob>) -> Self {
        self.overwrite_sender_public_key = Box::new(|_old_public_key| new_public_key);
        self
    }

    pub fn with_authentication_sender_delegations(
        mut self,
        new_delegations: Option<Vec<SignedDelegation>>,
    ) -> Self {
        self.overwrite_sender_delegations = Box::new(|_old_delegations| new_delegations);
        self
    }

    pub fn corrupt_authentication_sender_signature(mut self) -> Self {
        self.overwrite_sender_signature = Box::new(|signature| {
            let mut corrupted_signature = signature.expect("cannot corrupt empty signature");
            flip_a_bit_mut(&mut corrupted_signature.0);
            Some(corrupted_signature)
        });
        self
    }
}

impl<C: HttpRequestEnvelopeContent, T> HttpRequestBuilderGeneric<C, T> {
    pub fn with_ingress_expiry_at(mut self, ingress_expiry_time: Time) -> Self {
        self.content.set_ingress_expiry(ingress_expiry_time);
        self
    }

    pub fn with_nonce(mut self, nonce: Vec<u8>) -> Self {
        self.content.set_nonce(nonce);
        self
    }
}

impl<T> HttpRequestBuilderGeneric<HttpCanisterUpdate, T> {
    pub fn with_sender_info(mut self, sender_info: RawSignedSenderInfo) -> Self {
        self.content.sender_info = Some(sender_info);
        self
    }
}

impl<T> HttpRequestBuilderGeneric<HttpUserQuery, T> {
    pub fn with_sender_info(mut self, sender_info: RawSignedSenderInfo) -> Self {
        self.content.sender_info = Some(sender_info);
        self
    }
}

impl<T> HttpRequestBuilderGeneric<HttpReadState, T> {
    pub fn with_paths(mut self, paths: Vec<Path>) -> Self {
        self.content.paths = paths;
        self
    }
}

impl<ReqContent, EnvelopeContent, Auth> HttpRequestBuilderGeneric<EnvelopeContent, Auth>
where
    EnvelopeContent: HttpRequestEnvelopeContent<HttpRequestContentType = ReqContent>,
    Auth: HttpRequestEnvelopeFactory,
{
    pub fn build(mut self) -> HttpRequest<ReqContent> {
        self.content
            .set_sender((self.overwrite_sender)(self.authentication.sender()));
        let message_id = self.content.id();
        let sender_pubkey =
            (self.overwrite_sender_public_key)(self.authentication.sender_public_key());
        let sender_sig =
            (self.overwrite_sender_signature)(self.authentication.sender_signature(&message_id));
        let sender_delegation =
            (self.overwrite_sender_delegations)(self.authentication.sender_delegations());

        self.content
            .into_request(sender_pubkey, sender_sig, sender_delegation)
    }
}

impl<C: HttpRequestEnvelopeContentWithCanisterId, T: HttpRequestEnvelopeFactory>
    HttpRequestBuilderGeneric<C, T>
{
    pub fn with_canister_id(mut self, new_canister_id: Blob) -> Self {
        self.content.set_canister_id(new_canister_id);
        self
    }
}

/// A trait to unify HttpCanisterUpdate, HttpUserQuery and HttpReadState
pub trait HttpRequestEnvelopeContent {
    type HttpRequestContentType;

    fn set_sender(&mut self, sender: Blob);
    fn set_ingress_expiry(&mut self, ingress_expiry: Time);

    fn set_nonce(&mut self, nonce: Vec<u8>);
    fn id(&self) -> MessageId;
    fn into_request(
        self,
        sender_pubkey: Option<Blob>,
        sender_sig: Option<Blob>,
        sender_delegation: Option<Vec<SignedDelegation>>,
    ) -> HttpRequest<Self::HttpRequestContentType>;
}

pub trait HttpRequestEnvelopeContentWithCanisterId {
    fn set_canister_id(&mut self, canister_id: Blob);
}

impl HttpRequestEnvelopeContent for HttpCanisterUpdate {
    type HttpRequestContentType = SignedIngressContent;

    fn set_sender(&mut self, sender: Blob) {
        self.sender = sender;
    }

    fn set_ingress_expiry(&mut self, ingress_expiry: Time) {
        self.ingress_expiry = ingress_expiry.as_nanos_since_unix_epoch();
    }

    fn set_nonce(&mut self, nonce: Vec<u8>) {
        self.nonce = Some(Blob(nonce));
    }

    fn id(&self) -> MessageId {
        MessageId::from(self.representation_independent_hash())
    }

    fn into_request(
        self,
        sender_pubkey: Option<Blob>,
        sender_sig: Option<Blob>,
        sender_delegation: Option<Vec<SignedDelegation>>,
    ) -> HttpRequest<Self::HttpRequestContentType> {
        HttpRequest::try_from(HttpRequestEnvelope::<HttpCallContent> {
            content: HttpCallContent::Call { update: self },
            sender_pubkey,
            sender_sig,
            sender_delegation,
        })
        .expect("valid HTTP request")
    }
}

impl HttpRequestEnvelopeContentWithCanisterId for HttpCanisterUpdate {
    fn set_canister_id(&mut self, canister_id: Blob) {
        self.canister_id = canister_id;
    }
}

impl HttpRequestEnvelopeContent for HttpUserQuery {
    type HttpRequestContentType = Query;

    fn set_sender(&mut self, sender: Blob) {
        self.sender = sender;
    }

    fn set_ingress_expiry(&mut self, ingress_expiry: Time) {
        self.ingress_expiry = ingress_expiry.as_nanos_since_unix_epoch();
    }

    fn set_nonce(&mut self, nonce: Vec<u8>) {
        self.nonce = Some(Blob(nonce));
    }

    fn id(&self) -> MessageId {
        MessageId::from(self.representation_independent_hash())
    }

    fn into_request(
        self,
        sender_pubkey: Option<Blob>,
        sender_sig: Option<Blob>,
        sender_delegation: Option<Vec<SignedDelegation>>,
    ) -> HttpRequest<Self::HttpRequestContentType> {
        HttpRequest::try_from(HttpRequestEnvelope::<HttpQueryContent> {
            content: HttpQueryContent::Query { query: self },
            sender_pubkey,
            sender_sig,
            sender_delegation,
        })
        .expect("valid HTTP request")
    }
}

impl HttpRequestEnvelopeContentWithCanisterId for HttpUserQuery {
    fn set_canister_id(&mut self, canister_id: Blob) {
        self.canister_id = canister_id;
    }
}

impl HttpRequestEnvelopeContent for HttpReadState {
    type HttpRequestContentType = ReadState;

    fn set_sender(&mut self, sender: Blob) {
        self.sender = sender;
    }

    fn set_ingress_expiry(&mut self, ingress_expiry: Time) {
        self.ingress_expiry = ingress_expiry.as_nanos_since_unix_epoch();
    }

    fn set_nonce(&mut self, nonce: Vec<u8>) {
        self.nonce = Some(Blob(nonce));
    }

    fn id(&self) -> MessageId {
        MessageId::from(self.representation_independent_hash())
    }

    fn into_request(
        self,
        sender_pubkey: Option<Blob>,
        sender_sig: Option<Blob>,
        sender_delegation: Option<Vec<SignedDelegation>>,
    ) -> HttpRequest<Self::HttpRequestContentType> {
        HttpRequest::try_from(HttpRequestEnvelope::<HttpReadStateContent> {
            content: HttpReadStateContent::ReadState { read_state: self },
            sender_pubkey,
            sender_sig,
            sender_delegation,
        })
        .expect("valid HTTP request")
    }
}

#[derive(Clone, Eq, PartialEq, Debug, EnumCount)]
pub enum AuthenticationScheme {
    Anonymous,
    Direct(DirectAuthenticationScheme),
    Delegation(DelegationChain),
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct CanisterSigner {
    pub seed: Vec<u8>,
    pub canister_id: CanisterId,
    pub root_public_key: ThresholdSigPublicKey,
    pub root_secret_key: SecretKeyBytes,
}

impl CanisterSigner {
    pub fn canister_public_key_raw(&self) -> Vec<u8> {
        use ic_crypto_test_utils::canister_signatures::canister_sig_pub_key_to_bytes;
        canister_sig_pub_key_to_bytes(self.canister_id, &self.seed)
    }

    pub fn sign<T: Signable>(&self, message: &T) -> CanisterSig {
        use ic_certification_test_utils::CertificateBuilder;
        use ic_certification_test_utils::CertificateData;
        use ic_crypto_iccsa::types::Signature;
        use ic_crypto_iccsa_test_utils::{new_canister_state_tree, witness_from_tree};

        let canister_state = {
            let message_to_sign = message.as_signed_bytes();
            let canister_state_tree = new_canister_state_tree(&self.seed, &message_to_sign);
            let mixed_tree = witness_from_tree(canister_state_tree);
            let hash_tree_digest = mixed_tree.digest();

            CanisterState {
                seed: self.seed.to_vec(),
                msg: message_to_sign,
                witness: mixed_tree,
                root_digest: hash_tree_digest,
            }
        };

        let certificate_data = CertificateData::CanisterData {
            canister_id: self.canister_id,
            certified_data: canister_state.root_digest,
        };
        let (_cert, _root_pk, cbor_cert) = CertificateBuilder::new(certificate_data)
            .with_root_of_trust(self.root_public_key, self.root_secret_key.clone())
            .build();
        let sig_with_canister_witness = Signature {
            certificate: Blob(cbor_cert),
            tree: canister_state.witness,
        };
        CanisterSig(serialize_to_cbor(&sig_with_canister_witness))
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub enum DirectAuthenticationScheme {
    UserKeyPair(Ed25519KeyPair),
    CanisterSignature(CanisterSigner),
    /// An RSA key that produces plain RSA PKCS#1 v1.5 signatures with SHA-256,
    /// with the public key encoded as a DER `SubjectPublicKeyInfo`.
    ///
    /// The IC accepts RSA only for WebAuthn signatures, so requests and
    /// delegations signed with this scheme are invalid.
    PlainRsaKeyPair(Box<rsa::PrivateKey>),
    /// An RSA key that produces WebAuthn signatures (RSA PKCS#1 v1.5 with
    /// SHA-256), with the public key encoded as a DER-wrapped COSE key.
    WebAuthnRsaKeyPair(Box<rsa::PrivateKey>),
}

pub trait HttpRequestEnvelopeFactory {
    fn sender(&self) -> Blob;
    fn sender_public_key(&self) -> Option<Blob>;
    fn sender_signature(&self, message: &MessageId) -> Option<Blob>;
    fn sender_delegations(&self) -> Option<Vec<SignedDelegation>>;
}

impl HttpRequestEnvelopeFactory for AuthenticationScheme {
    fn sender(&self) -> Blob {
        match self {
            AuthenticationScheme::Anonymous => Blob(vec![ANONYMOUS_SENDER]),
            AuthenticationScheme::Direct(auth) => {
                Blob(PrincipalId::new_self_authenticating(&auth.public_key_der()).to_vec())
            }
            AuthenticationScheme::Delegation(chain) => {
                Blob(PrincipalId::new_self_authenticating(&chain.start.public_key_der()).to_vec())
            }
        }
    }

    fn sender_public_key(&self) -> Option<Blob> {
        match &self {
            AuthenticationScheme::Anonymous => None,
            AuthenticationScheme::Direct(auth) => Some(Blob(auth.public_key_der())),
            AuthenticationScheme::Delegation(chain) => Some(Blob(chain.start.public_key_der())),
        }
    }

    fn sender_signature(&self, message: &MessageId) -> Option<Blob> {
        match &self {
            AuthenticationScheme::Anonymous => None,
            AuthenticationScheme::Direct(auth) => Some(Blob(auth.sign(message))),
            AuthenticationScheme::Delegation(chain) => Some(Blob(chain.end.sign(message))),
        }
    }

    fn sender_delegations(&self) -> Option<Vec<SignedDelegation>> {
        match &self {
            AuthenticationScheme::Anonymous => None,
            AuthenticationScheme::Direct(_) => None,
            AuthenticationScheme::Delegation(chain) => Some(chain.signed_delegations.clone()),
        }
    }
}

impl DirectAuthenticationScheme {
    pub fn public_key_raw(&self) -> Vec<u8> {
        match self {
            DirectAuthenticationScheme::UserKeyPair(keypair) => keypair.public_key.to_vec(),
            DirectAuthenticationScheme::CanisterSignature(signer) => {
                signer.canister_public_key_raw()
            }
            DirectAuthenticationScheme::PlainRsaKeyPair(secret_key) => {
                use rsa::pkcs1::EncodeRsaPublicKey;
                rsa::PublicKey::from(secret_key.as_ref())
                    .to_pkcs1_der()
                    .expect("error encoding RSA public key")
                    .into_vec()
            }
            DirectAuthenticationScheme::WebAuthnRsaKeyPair(secret_key) => {
                rsa_cose_public_key(&rsa::PublicKey::from(secret_key.as_ref()))
            }
        }
    }

    pub fn public_key_der(&self) -> Vec<u8> {
        use ic_crypto_internal_basic_sig_der_utils::subject_public_key_info_der;

        match self {
            DirectAuthenticationScheme::UserKeyPair(_) => {
                ed25519_public_key_to_der(self.public_key_raw())
            }

            DirectAuthenticationScheme::CanisterSignature { .. } => {
                subject_public_key_info_der(oid_canister_signature(), &self.public_key_raw())
                    .expect("error encoding to DER")
            }
            DirectAuthenticationScheme::PlainRsaKeyPair(secret_key) => {
                use rsa::pkcs8::EncodePublicKey;
                rsa::PublicKey::from(secret_key.as_ref())
                    .to_public_key_der()
                    .expect("error encoding RSA public key")
                    .into_vec()
            }
            DirectAuthenticationScheme::WebAuthnRsaKeyPair(_) => {
                subject_public_key_info_der(oid_der_wrapped_cose(), &self.public_key_raw())
                    .expect("error encoding to DER")
            }
        }
    }

    fn sign<T: Signable>(&self, message: &T) -> Vec<u8> {
        match self {
            DirectAuthenticationScheme::UserKeyPair(keypair) => {
                keypair.sign(&message.as_signed_bytes()).to_vec()
            }
            DirectAuthenticationScheme::CanisterSignature(signer) => signer.sign(message).0,
            DirectAuthenticationScheme::PlainRsaKeyPair(secret_key) => {
                rsa_pkcs1_sha256_sign(secret_key, &message.as_signed_bytes())
            }
            DirectAuthenticationScheme::WebAuthnRsaKeyPair(secret_key) => {
                webauthn_sign(&message.as_signed_bytes(), |bytes| {
                    rsa_pkcs1_sha256_sign(secret_key, bytes)
                })
            }
        }
    }

    fn delegate_to(
        &self,
        other: &DirectAuthenticationScheme,
        expiration: Time,
    ) -> SignedDelegation {
        let delegation = Delegation::new(other.public_key_der(), expiration);
        let signature = self.sign(&delegation);
        SignedDelegation::new(delegation, signature)
    }

    /// Creates a delegation that only applies to requests sent to one of the canisters in the list of targets.
    fn delegate_to_with_targets(
        &self,
        other: &DirectAuthenticationScheme,
        expiration: Time,
        targets: Vec<CanisterId>,
    ) -> SignedDelegation {
        let delegation = Delegation::new(other.public_key_der(), expiration).with_targets(targets);
        let signature = self.sign(&delegation);
        SignedDelegation::new(delegation, signature)
    }

    /// Creates a delegation that restricts the kinds of calls the delegate
    /// may make.
    fn delegate_to_with_permissions(
        &self,
        other: &DirectAuthenticationScheme,
        expiration: Time,
        permissions: DelegationPermissions,
    ) -> SignedDelegation {
        let delegation =
            Delegation::new(other.public_key_der(), expiration).with_permissions(permissions);
        let signature = self.sign(&delegation);
        SignedDelegation::new(delegation, signature)
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct DelegationChain {
    start: DirectAuthenticationScheme,
    end: DirectAuthenticationScheme,
    signed_delegations: Vec<SignedDelegation>,
}

impl DelegationChain {
    pub fn rooted_at(start: DirectAuthenticationScheme) -> DelegationChainBuilder {
        DelegationChainBuilder::new(start)
    }

    pub fn len(&self) -> usize {
        self.signed_delegations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.signed_delegations.is_empty()
    }
}

#[derive(Clone, Debug)]
pub struct DelegationChainBuilder {
    start: DirectAuthenticationScheme,
    end: Option<DirectAuthenticationScheme>,
    signed_delegations: Vec<SignedDelegation>,
}

impl DelegationChainBuilder {
    pub fn new(start: DirectAuthenticationScheme) -> Self {
        DelegationChainBuilder {
            start,
            end: None,
            signed_delegations: vec![],
        }
    }

    pub fn current_end(&self) -> &DirectAuthenticationScheme {
        self.end.as_ref().unwrap_or(&self.start)
    }

    pub fn delegate_to(mut self, new_end: DirectAuthenticationScheme, expiration: Time) -> Self {
        let current_end = self.current_end();
        self.signed_delegations
            .push(current_end.delegate_to(&new_end, expiration));
        self.end = Some(new_end);
        self
    }

    pub fn delegate_to_with_targets(
        mut self,
        new_end: DirectAuthenticationScheme,
        expiration: Time,
        targets: Vec<CanisterId>,
    ) -> Self {
        let current_end = self.end.unwrap_or_else(|| self.start.clone());
        self.signed_delegations
            .push(current_end.delegate_to_with_targets(&new_end, expiration, targets));
        self.end = Some(new_end);
        self
    }

    pub fn delegate_to_with_permissions(
        mut self,
        new_end: DirectAuthenticationScheme,
        expiration: Time,
        permissions: DelegationPermissions,
    ) -> Self {
        let current_end = self.end.unwrap_or_else(|| self.start.clone());
        self.signed_delegations
            .push(current_end.delegate_to_with_permissions(&new_end, expiration, permissions));
        self.end = Some(new_end);
        self
    }

    pub fn change_last_delegation<F: FnOnce(SignedDelegationBuilder) -> SignedDelegationBuilder>(
        mut self,
        change: F,
    ) -> Self {
        let last_delegation = self
            .signed_delegations
            .pop()
            .expect("no delegations to change!");
        let new_delegation = change(last_delegation.into_builder()).build();
        self.signed_delegations.push(new_delegation);
        self
    }

    pub fn number_of_signed_delegations(&self) -> usize {
        self.signed_delegations.len()
    }

    pub fn build(self) -> DelegationChain {
        DelegationChain {
            start: self.start,
            end: self.end.expect("Missing end of delegation chain"),
            signed_delegations: self.signed_delegations,
        }
    }
}

/// Construct a delegation chain rooted at the first element in the vector
/// of direct authentication schemes that delegates to the next element.
impl From<(Vec<DirectAuthenticationScheme>, Time)> for DelegationChainBuilder {
    fn from((schemes, expiration): (Vec<DirectAuthenticationScheme>, Time)) -> Self {
        assert!(
            !schemes.is_empty(),
            "cannot build delegation chain from empty vector of authentication schemes"
        );
        let mut builder = None;
        for scheme in schemes.into_iter() {
            builder = match builder {
                None => Some(DelegationChain::rooted_at(scheme)),
                Some(prev_builder) => Some(prev_builder.delegate_to(scheme, expiration)),
            }
        }
        builder.expect("cannot be empty")
    }
}

pub fn flip_a_bit_mut(input: &mut [u8]) {
    *input
        .last_mut()
        .expect("cannot flip a bit in an empty slice!") ^= 1;
}

pub trait IntoBuilder {
    type BuilderType;

    /// Creates a new builder that starts out with all the values given by `self`.
    /// This is particularly useful when `self` is an instance of an immutable struct
    /// and a slightly different instance is needed.
    fn into_builder(self) -> Self::BuilderType;
}

impl IntoBuilder for SignedDelegation {
    type BuilderType = SignedDelegationBuilder;

    fn into_builder(self) -> Self::BuilderType {
        let signature = self.signature().clone().0;
        let delegation = self.take_delegation();
        let pubkey = delegation.pubkey().clone();
        let expiration = delegation.expiration();
        let targets = delegation.targets().expect("invalid canister IDs");
        SignedDelegationBuilder {
            pubkey,
            expiration,
            targets: targets.map(|ids| ids.into_iter().collect()),
            signature,
        }
    }
}

pub struct SignedDelegationBuilder {
    pubkey: Vec<u8>,
    expiration: Time,
    targets: Option<Vec<CanisterId>>,
    signature: Vec<u8>,
}

impl SignedDelegationBuilder {
    pub fn build(self) -> SignedDelegation {
        let delegation = match self.targets {
            Some(canister_ids) => {
                Delegation::new(self.pubkey, self.expiration).with_targets(canister_ids)
            }
            None => Delegation::new(self.pubkey, self.expiration),
        };
        SignedDelegation::new(delegation, self.signature)
    }

    pub fn corrupt_signature(mut self) -> Self {
        flip_a_bit_mut(&mut self.signature);
        self
    }

    pub fn with_public_key(mut self, new_public_key: Vec<u8>) -> Self {
        self.pubkey = new_public_key;
        self
    }
}

fn oid_der_wrapped_cose() -> OID {
    use simple_asn1::oid;

    // OID 1.3.6.1.4.1.56387.1.1
    // (iso.org.dod.internet.private.enterprise.dfinity.mechanisms.der-wrapped-cose)
    // See https://internetcomputer.org/docs/current/references/ic-interface-spec#webauthn
    oid!(1, 3, 6, 1, 4, 1, 56387, 1, 1)
}

fn oid_canister_signature() -> OID {
    use simple_asn1::oid;

    // OID 1.3.6.1.4.1.56387.1.2
    // (iso.org.dod.internet.private.enterprise.dfinity.mechanisms.canister-signature)
    // See https://internetcomputer.org/docs/current/references/ic-interface-spec#canister-signatures
    oid!(1, 3, 6, 1, 4, 1, 56387, 1, 2)
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct RootOfTrust {
    pub public_key: ThresholdSigPublicKey,
    pub secret_key: SecretKeyBytes,
}

impl RootOfTrust {
    pub fn new_random<R: Rng + CryptoRng>(rng: &mut R) -> Self {
        let (public_key, secret_key) = generate_root_of_trust(rng);
        RootOfTrust {
            public_key,
            secret_key,
        }
    }
}

pub fn all_authentication_schemes<R: Rng + CryptoRng>(rng: &mut R) -> Vec<AuthenticationScheme> {
    use strum::EnumCount;

    let schemes = vec![
        AuthenticationScheme::Anonymous,
        AuthenticationScheme::Direct(random_user_key_pair(rng)),
        AuthenticationScheme::Direct(canister_signature_with_hard_coded_root_of_trust()),
        AuthenticationScheme::Delegation(
            DelegationChain::rooted_at(random_user_key_pair(rng))
                .delegate_to(random_user_key_pair(rng), CURRENT_TIME)
                .build(),
        ),
    ];
    assert_eq!(schemes.len(), AuthenticationScheme::COUNT + 1);
    schemes
}

pub fn all_authentication_schemes_except<R: Rng + CryptoRng>(
    exception: AuthenticationScheme,
    rng: &mut R,
) -> Vec<AuthenticationScheme> {
    let all_schemes = all_authentication_schemes(rng);
    all_schemes
        .into_iter()
        .filter(|scheme| scheme != &exception)
        .collect()
}

pub fn random_user_key_pair<R: Rng + CryptoRng>(rng: &mut R) -> DirectAuthenticationScheme {
    UserKeyPair(Ed25519KeyPair::generate(rng))
}

/// Returns a plain RSA authentication scheme with a fixed 2048-bit key.
///
/// The key is fixed because RSA key generation is slow in unoptimized builds.
pub fn plain_rsa_key_pair() -> DirectAuthenticationScheme {
    DirectAuthenticationScheme::PlainRsaKeyPair(Box::new(rsa_test_secret_key()))
}

/// Returns a WebAuthn RSA authentication scheme with a fixed 2048-bit key.
///
/// The key is fixed because RSA key generation is slow in unoptimized builds.
pub fn webauthn_rsa_key_pair() -> DirectAuthenticationScheme {
    DirectAuthenticationScheme::WebAuthnRsaKeyPair(Box::new(rsa_test_secret_key()))
}

fn rsa_test_secret_key() -> rsa::PrivateKey {
    use rsa::pkcs8::DecodePrivateKey;

    // A 2048-bit RSA key in PKCS#8 DER, generated for these tests with
    // `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform DER`.
    const RSA_TEST_SECRET_KEY_PKCS8_DER_HEX: &str = concat!(
        "308204be020100300d06092a864886f70d0101010500048204a8308204a40201000282010100bdf5241a28eed1eed3fc",
        "4363537eec0808135bf0a28df05f34b0c5fe93239f807ba184f8953b80d2be531e8feca02dd501935f571191b21383e2",
        "cf875b7cab7690ac26204832cc60ed8b1a73c8ff3196ac3a6a4d26ef9fe7fd1f3f3db5c927b6f30036d0fb8445abf6df",
        "769c862f8380e806fa2c72405424a12fb9afc8f1e362bacb8d04af490ef7420741d6a32baef9f2b8b6cd8b82fc94f070",
        "db49a3fab0ca70b395c3d9165035f78b3da38f9eef11b483315189b9bfc8cc142c00650240a1c8003da0e1ca92a98a19",
        "fe295d73f34cdf69f3ae730e886976842712d086a0401017c193a04ea18e4614eb41f657723c01ec8c434150868fa934",
        "0a3669b0b6ab0203010001028201003c9daa4c92bd4ace6c64f6580ebfd4afe76bce0de6c1666feb0f71ceffc30155ed",
        "9da821eef512f1acfc37277439d50640bf775000723ea20d96e5e46aa448cec7f1b724dc0521c4d86868238483329ec3",
        "0cccf91bb0a19554e790b5af79a62bb2356248a3ca1cb5784cecbb9bf2338382071ff3e8ed702c54273798c985aeaa38",
        "0cd1b4236f226aa2b61fb369381af98bde2da56f6ab2fe5492e47ca6cb48fbf9fabdd71c4e18f3448ff6a3b5821e7e9a",
        "041d367271ddc9ca46441337cfa1edc3a78b60f4280654084461876ed1cb732b8f35c92478c541592de8f0659a551c1a",
        "ce22ca13674f2e46bd64dd3a5fe4b9f9d154af77da1a3f26e8fe53a451986102818100f715baf14ec38e04f76b8cf149",
        "f50677ce1332a8a5298527c0bf067d943ef69efa17738b96381b04cb228292c8f98db76e3f36aff08eb434ee83013d0f",
        "ab9d17a2a12729e47c66fc81d93147e941122abaa3ffb5fc4ce422261eac873ce186630b844c4f15d304c2656a9d2511",
        "90a03c828ce08b816e79ec290f6ad0909f6a5b02818100c4cfbcfc1170a8a5bee708ab052be2349299ac33b91ddbf045",
        "2ffcfa709c6158316d17cde87095b59ac8fb1104db9bd50c1f954ab3c9f51e854b8f3230e2d0dd28996dc98fde8fcee2",
        "532a22e73d18f7433ca6cf5df814e5643633a719bcfcb3117ff037353b0231fb7a3d23930d8f9757c50bd046391b8556",
        "1ae35423a675f10281803517643de990b77975b894665c5fdbedee47cdc0d30c62e231d65a0cadc801b21346eabaf9a2",
        "409bfd1203408b12a452dfcb9172a89be138e66f1bdb04fcf91a55058fa6bec3c455498963bf71ed5b7bf6f2ba455e5b",
        "1f41ff32e41b83076a9ae9a499c8fc85852648286a6fc6a06eedd19777c042257ce933c16e5036632ab50281810091b2",
        "47f142e7e7b16bb594d1262eea7288e4827a77dc06e9c40e5674ffd084afc9473d8c0d3aeb595990d76c2df075582e75",
        "630bbe350fe4dc40a76d3c8b6c9b8c66a8c3c261bc8c2737f1c58cf1c9fda224d0484b045053d0efdf252104aafdd542",
        "a50df9b60955ff18eb11ded6f729ceabeca6ee95702e31240e8e4725ffc102818100ab1da06e69b2ccc4b32e2c048a0e",
        "b1de3f39ae0240be34717afbd98319205526a5e5708a53c5caf26bb15a114c76377bc96855e3c7d7d0bdad901ff87518",
        "a06812b039895429717c91e22cb2bf0707f6136c7e19873be6cdf2c22df2ffffd40c35f8dffa4e24db9897ad28c5af45",
        "ed3af16c40d2e538bc31b7f8efd388aeec84",
    );
    let der = hex::decode(RSA_TEST_SECRET_KEY_PKCS8_DER_HEX).expect("invalid hex");
    rsa::PrivateKey::from_pkcs8_der(&der).expect("invalid RSA test key")
}

fn rsa_pkcs1_sha256_sign(secret_key: &rsa::PrivateKey, message: &[u8]) -> Vec<u8> {
    use rsa::signature::{SignatureEncoding, Signer};

    rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(secret_key.clone())
        .sign(message)
        .to_vec()
}

/// Encodes an RSA public key as a COSE key for the RS256 algorithm.
///
/// See RFC 8230 ("Using RSA Algorithms with CBOR Object Signing and Encryption
/// (COSE) Messages") and RFC 8812 for the labels and values.
fn rsa_cose_public_key(public_key: &rsa::PublicKey) -> Vec<u8> {
    use rsa::traits::PublicKeyParts;
    use serde_cbor::Value;

    const COSE_PARAM_KTY: Value = Value::Integer(1);
    const COSE_PARAM_KTY_RSA: Value = Value::Integer(3);
    const COSE_PARAM_ALG: Value = Value::Integer(3);
    const COSE_PARAM_ALG_RS256: Value = Value::Integer(-257);
    const COSE_PARAM_RSA_N: Value = Value::Integer(-1);
    const COSE_PARAM_RSA_E: Value = Value::Integer(-2);

    let cose_key = Value::Map(std::collections::BTreeMap::from([
        (COSE_PARAM_KTY, COSE_PARAM_KTY_RSA),
        (COSE_PARAM_ALG, COSE_PARAM_ALG_RS256),
        (
            COSE_PARAM_RSA_N,
            Value::Bytes(public_key.n_bytes().into_vec()),
        ),
        (
            COSE_PARAM_RSA_E,
            Value::Bytes(public_key.e_bytes().into_vec()),
        ),
    ]));
    serde_cbor::to_vec(&cose_key).expect("error encoding COSE key")
}

/// Produces a WebAuthn signature on `message`, which is used as the challenge.
///
/// `sign` signs the bytes `authenticatorData · SHA-256(clientDataJSON)`, as
/// specified in the WebAuthn recommendation.
fn webauthn_sign<F: FnOnce(&[u8]) -> Vec<u8>>(message: &[u8], sign: F) -> Vec<u8> {
    use base64::prelude::*;
    use rsa::sha2::{Digest, Sha256};
    use serde::Serialize;

    let authenticator_data = b"arbitrary authenticator data".to_vec();
    let client_data_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://example.com"}}"#,
        BASE64_URL_SAFE_NO_PAD.encode(message)
    )
    .into_bytes();
    let signed_bytes = [
        authenticator_data.as_slice(),
        Sha256::digest(&client_data_json).as_slice(),
    ]
    .concat();
    let signature = WebAuthnSignature::new(
        Blob(authenticator_data),
        Blob(client_data_json),
        Blob(sign(&signed_bytes)),
    );

    let mut serializer = serde_cbor::Serializer::new(Vec::new());
    serializer
        .self_describe()
        .expect("error writing CBOR self-describe tag");
    signature
        .serialize(&mut serializer)
        .expect("error encoding WebAuthn signature");
    serializer.into_inner()
}

pub fn canister_signature_with_hard_coded_root_of_trust() -> DirectAuthenticationScheme {
    canister_signature(hard_coded_root_of_trust())
}

pub fn canister_signature(root_of_trust: RootOfTrust) -> DirectAuthenticationScheme {
    CanisterSignature(CanisterSigner {
        seed: CANISTER_SIGNATURE_SEED.to_vec(),
        canister_id: CANISTER_ID_SIGNER,
        root_public_key: root_of_trust.public_key,
        root_secret_key: root_of_trust.secret_key,
    })
}

pub fn hard_coded_root_of_trust() -> RootOfTrust {
    use ic_crypto_internal_types::sign::threshold_sig::public_key::bls12_381;
    use ic_crypto_secrets_containers::SecretArray;

    const ROOT_OF_TRUST_PUBLIC_KEY_BYTES: [u8; 96] = [
        152, 219, 31, 20, 68, 111, 213, 221, 156, 86, 221, 18, 142, 166, 221, 206, 74, 193, 225,
        199, 24, 146, 180, 58, 0, 224, 163, 131, 175, 49, 45, 203, 92, 166, 2, 191, 98, 128, 79,
        191, 103, 152, 95, 3, 230, 140, 98, 80, 23, 139, 212, 185, 70, 195, 15, 58, 10, 73, 28,
        186, 83, 34, 195, 148, 210, 6, 115, 167, 155, 233, 213, 229, 174, 102, 44, 112, 231, 238,
        186, 167, 154, 241, 122, 206, 52, 52, 127, 205, 84, 203, 97, 160, 135, 103, 43, 74,
    ];
    const ROOT_OF_TRUST_SECRET_KEY: [u8; 32] = [
        91, 5, 19, 183, 21, 92, 188, 34, 41, 208, 100, 138, 160, 79, 45, 79, 251, 98, 10, 131, 65,
        199, 151, 20, 46, 28, 231, 217, 89, 240, 217, 154,
    ];
    let public_key =
        ThresholdSigPublicKey::from(bls12_381::PublicKeyBytes(ROOT_OF_TRUST_PUBLIC_KEY_BYTES));
    let secret_key = SecretKeyBytes::new(SecretArray::new_and_dont_zeroize_argument(
        &ROOT_OF_TRUST_SECRET_KEY,
    ));
    RootOfTrust {
        public_key,
        secret_key,
    }
}

pub fn icp_mainnet_root_public_key_for_testing() -> ThresholdSigPublicKey {
    use ic_crypto_internal_types::sign::threshold_sig::public_key::bls12_381;

    // Copied from https://github.com/dfinity/ic/blob/d4a83a9e33b49efd80141d593fbc97157055f0b8/rs/crypto/utils/threshold_sig_der/tests/tests.rs#L29
    const ICP_MAINNET_ROOT_PUBLIC_KEY_BYTES_FOR_TESTING: [u8; 96] = [
        0x81, 0x4C, 0x0E, 0x6E, 0xC7, 0x1F, 0xAB, 0x58, 0x3B, 0x08, 0xBD, 0x81, 0x37, 0x3C, 0x25,
        0x5C, 0x3C, 0x37, 0x1B, 0x2E, 0x84, 0x86, 0x3C, 0x98, 0xA4, 0xF1, 0xE0, 0x8B, 0x74, 0x23,
        0x5D, 0x14, 0xFB, 0x5D, 0x9C, 0x0C, 0xD5, 0x46, 0xD9, 0x68, 0x5F, 0x91, 0x3A, 0x0C, 0x0B,
        0x2C, 0xC5, 0x34, 0x15, 0x83, 0xBF, 0x4B, 0x43, 0x92, 0xE4, 0x67, 0xDB, 0x96, 0xD6, 0x5B,
        0x9B, 0xB4, 0xCB, 0x71, 0x71, 0x12, 0xF8, 0x47, 0x2E, 0x0D, 0x5A, 0x4D, 0x14, 0x50, 0x5F,
        0xFD, 0x74, 0x84, 0xB0, 0x12, 0x91, 0x09, 0x1C, 0x5F, 0x87, 0xB9, 0x88, 0x83, 0x46, 0x3F,
        0x98, 0x09, 0x1A, 0x0B, 0xAA, 0xAE,
    ];

    ThresholdSigPublicKey::from(bls12_381::PublicKeyBytes(
        ICP_MAINNET_ROOT_PUBLIC_KEY_BYTES_FOR_TESTING,
    ))
}
