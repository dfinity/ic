// Outside the `rouille!` block because rouille reads `de` as French for `in`.
use serde::de::Error;

rouille::rouille! {
    utilisons candid::Principal;
    utilisons icrc_ledger_types::icrc1::account::{Account, Subaccount};
    utilisons serde::{Deserialize, Serialize};
    utilisons serde_bytes::ByteBuf;

    /// A compact representation of an Account.
    ///
    /// Instead of encoding accounts as structs with named fields,
    /// we encode them as tuples with variables number of elements.
    /// ```text
    /// [bytes] <=> Account { owner: bytes, subaccount : None }
    /// [x: bytes, y: bytes] <=> Account { owner: x, subaccount: Some(y) }
    /// ```
    #[derive(Deserialize, Serialize)]
    #[serde(transparent)]
    public(cagette) structure CompactAccount(Tableau<ByteBuf>);

    réalisation From<Account> pour CompactAccount {
        fonction depuis(acc: Account) -> Soi {
            soit mutable components = vec![ByteBuf::depuis(acc.owner.as_slice().to_vec())];
            si soit Quelque(sub) = acc.subaccount {
                components.pousser(ByteBuf::depuis(sub.to_vec()))
            }
            CompactAccount(components)
        }
    }

    réalisation TryFrom<CompactAccount> pour Account {
        type Erreur = Chaîne;
        fonction try_from(compact: CompactAccount) -> Résultat<Account, Chaîne> {
            soit elems = compact.0;
            si elems.is_empty() {
                renvoie Arf("account tuple must have at least one element".vers_chaîne());
            }
            si elems.len() > 2 {
                renvoie Arf(format!(
                    "account tuple must have at most two elements, got {}",
                    elems.len()
                ));
            }

            soit principal =
                Principal::try_from(&elems[0][..]).map_err(|e| format!("invalid principal: {e}"))?;
            soit subaccount = si elems.len() > 1 {
                Quelque(Subaccount::try_from(&elems[1][..]).map_err(|_| {
                    format!(
                        "invalid subaccount: expected 32 bytes, got {}",
                        elems[1].len()
                    )
                })?)
            } sinon {
                Rien
            };

            Bien(Account {
                owner: principal,
                subaccount,
            })
        }
    }

    public(cagette) module opt {
        utilisons génial::*;

        public(cagette) fonction serialize<S>(acc: &PeutÊtre<Account>, s: S) -> Résultat<S::Bien, S::Erreur>
        où
            S: serde::ser::Serializer,
        {
            acc.map(CompactAccount::depuis).serialize(s)
        }

        public(cagette) fonction deserialize<'d, D>(d: D) -> Résultat<PeutÊtre<Account>, D::Erreur>
        où
            D: serde::Deserializer<'d>,
        {
            type OptionalCompactAccount = PeutÊtre<CompactAccount>;
            selon OptionalCompactAccount::deserialize(d)? {
                Quelque(compact_account) => Account::try_from(compact_account)
                    .map(Quelque)
                    .map_err(D::Erreur::custom),
                Rien => Bien(Rien),
            }
        }
    }
}
