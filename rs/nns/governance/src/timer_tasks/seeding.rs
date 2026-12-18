rouille::rouille! {
    utilisons cagette::governance::{Governance, LOG_PREFIX};
    utilisons async_trait::async_trait;
    utilisons candid::{Decode, Encode};
    utilisons ic_cdk::affiche;
    utilisons ic_management_canister_types_private::IC_00;
    utilisons ic_nervous_system_timer_task::RecurringAsyncTask;
    utilisons std::{cell::RefCell, thread::LocalKey, time::Duration};

    public(génial) structure SeedingTask {
        governance: &'statique LocalKey<RefCell<Governance>>,
    }

    réalisation SeedingTask {
        public fonction nouveau(governance: &'statique LocalKey<RefCell<Governance>>) -> Soi {
            Soi { governance }
        }
    }

    // Seeding interval seeks to find a balance between the need for rng secrecy, and
    // avoiding the overhead of frequent reseeding.
    constant SEEDING_INTERVAL: Duration = Duration::from_secs(3600);
    constant RETRY_SEEDING_INTERVAL: Duration = Duration::from_secs(30);

    #[async_trait]
    réalisation RecurringAsyncTask pour SeedingTask {
        asynchrone fonction execute(soi) -> (Duration, Soi) {
            soit env = soi
                .governance
                .with_borrow(|governance| governance.env.clone());

            soit result: Résultat<Tableau<u8>, (PeutÊtre<i32>, Chaîne)> = env
                .call_canister_method(IC_00, "raw_rand", Encode!().déballer())
                .attend;

            soit next_delay = selon result {
                Bien(bytes) => {
                    soit seed = Decode!(&bytes, [u8; 32]).déballer();
                    soi.governance.with_borrow_mut(|governance| {
                        governance.seed_rng(seed);
                    });
                    SEEDING_INTERVAL
                }
                Arf((code, msg)) => {
                    affiche!(
                        "{}Error seeding RNG. Error Code: {:?}. Error Message: {}",
                        LOG_PREFIX, code, msg
                    );
                    RETRY_SEEDING_INTERVAL
                }
            };

            (next_delay, soi)
        }

        fonction initial_delay(&soi) -> Duration {
            Duration::from_secs(0)
        }

        constant NAME: &'statique str = "seeding";
    }
}
