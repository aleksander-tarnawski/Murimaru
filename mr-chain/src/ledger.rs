//! Balances, minting and burning. In Substrate this part is replaced by `pallet-balances`.

use alloc::collections::BTreeMap;

use crate::{AccountId, Balance, ChainError};

/// Money operations the rules need. In memory [`Ledger`] provides them; in Substrate, the runtime's
/// balances with a deposit account.
pub trait Bank {
    /// Takes from an account and leaves it in deposit.
    fn take(&mut self, who: &AccountId, amount: Balance) -> Result<(), ChainError>;
    /// Pays from the deposit.
    fn put(&mut self, who: &AccountId, amount: Balance) -> Result<(), ChainError>;
    /// Destroys from the deposit.
    fn burn(&mut self, amount: Balance) -> Result<(), ChainError>;
}

impl Bank for Ledger {
    fn take(&mut self, who: &AccountId, amount: Balance) -> Result<(), ChainError> {
        Ledger::take(self, who, amount)
    }
    fn put(&mut self, who: &AccountId, amount: Balance) -> Result<(), ChainError> {
        Ledger::put(self, who, amount);
        Ok(())
    }
    fn burn(&mut self, amount: Balance) -> Result<(), ChainError> {
        Ledger::burn(self, amount);
        Ok(())
    }
}

/// Book of free balances.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ledger {
    accounts: BTreeMap<AccountId, Balance>,
    minted: Balance,
    burned: Balance,
}

impl Ledger {
    /// Free balance.
    pub fn balance(&self, who: &AccountId) -> Balance {
        self.accounts.get(who).copied().unwrap_or(0)
    }

    /// Total minted since genesis. It never goes down: burning does not allow minting again.
    pub fn minted(&self) -> Balance {
        self.minted
    }

    /// Total burned since genesis.
    pub fn burned(&self) -> Balance {
        self.burned
    }

    /// Sum of the free balances.
    pub fn total_free(&self) -> Balance {
        self.accounts.values().sum()
    }

    /// Transfer between accounts.
    pub fn transfer(&mut self, from: &AccountId, to: &AccountId, amount: Balance) -> Result<(), ChainError> {
        self.take(from, amount)?;
        self.put(to, amount);
        Ok(())
    }

    /// Takes from an account. The caller is in charge of that amount (bond, deposit or burn).
    pub(crate) fn take(&mut self, who: &AccountId, amount: Balance) -> Result<(), ChainError> {
        let left = self.balance(who).checked_sub(amount).ok_or(ChainError::InsufficientBalance)?;
        if left == 0 {
            self.accounts.remove(who);
        } else {
            self.accounts.insert(*who, left);
        }
        Ok(())
    }

    /// Credits an amount taken earlier.
    pub(crate) fn put(&mut self, who: &AccountId, amount: Balance) {
        if amount > 0 {
            *self.accounts.entry(*who).or_default() += amount;
        }
    }

    /// Mints. The cap is guaranteed by [`crate::emission`] and the split.
    pub(crate) fn mint(&mut self, who: &AccountId, amount: Balance) {
        self.minted += amount;
        self.put(who, amount);
    }

    /// Destroys an amount taken earlier.
    pub(crate) fn burn(&mut self, amount: Balance) {
        self.burned += amount;
    }
}
