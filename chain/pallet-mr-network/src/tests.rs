use crate::{self as pallet_mr_network, EndsAt, Kind, Round};
use frame_support::{derive_impl, traits::Hooks};
use sp_runtime::BuildStorage;

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
    pub enum Test {
        System: frame_system,
        Timestamp: pallet_timestamp,
        MrNetwork: pallet_mr_network,
    }
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
    type Block = Block;
}

impl pallet_timestamp::Config for Test {
    type Moment = u64;
    type OnTimestampSet = ();
    type MinimumPeriod = frame_support::traits::ConstU64<1>;
    type WeightInfo = ();
}

impl crate::Config for Test {}

fn chain(network: Kind, round: u32, ends_at: Option<u64>) -> sp_io::TestExternalities {
    let storage = RuntimeGenesisConfig {
        mr_network: crate::GenesisConfig { network, round, ends_at, _config: Default::default() },
        ..Default::default()
    }
    .build_storage()
    .unwrap();
    storage.into()
}

#[test]
fn the_genesis_says_which_network_and_round() {
    chain(Kind::Test, 3, Some(1_000)).execute_with(|| {
        assert_eq!(crate::Network::<Test>::get(), Kind::Test);
        assert_eq!(Round::<Test>::get(), 3);
        assert_eq!(EndsAt::<Test>::get(), Some(1_000));
    });
    chain(Kind::Main, 0, None).execute_with(|| {
        assert_eq!(crate::Pallet::<Test>::kind(), Kind::Main);
        assert_eq!(EndsAt::<Test>::get(), None);
    });
}

#[test]
fn blocks_before_the_end_of_the_round_are_valid() {
    chain(Kind::Test, 1, Some(1_000)).execute_with(|| {
        pallet_timestamp::Now::<Test>::put(999);
        crate::Pallet::<Test>::on_finalize(1);
    });
}

#[test]
#[should_panic(expected = "round is over")]
fn no_block_is_valid_once_the_round_has_ended() {
    chain(Kind::Test, 1, Some(1_000)).execute_with(|| {
        pallet_timestamp::Now::<Test>::put(1_000);
        crate::Pallet::<Test>::on_finalize(1);
    });
}

#[test]
fn a_network_without_an_end_never_stops() {
    chain(Kind::Main, 0, None).execute_with(|| {
        pallet_timestamp::Now::<Test>::put(u64::MAX);
        crate::Pallet::<Test>::on_finalize(1);
    });
}
