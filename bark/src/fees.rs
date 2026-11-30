//! Fee estimation for various wallet operations.

use anyhow::Context;
use bitcoin::Amount;

use ark::{Vtxo, VtxoId};
use ark::fees::VtxoFeeInfo;

use crate::Wallet;

/// Solve against one fixed eligible input snapshot. With fixed nonnegative fee
/// buckets, both the charged amount and its rounded fee are monotone. Changing
/// selected inputs while searching would invalidate this property.
fn maximum_lightning_amount(
    fees: &ark::fees::LightningSendFees,
    inputs: &[VtxoFeeInfo],
    maximum: Option<Amount>,
) -> anyhow::Result<(Amount, Amount)> {
    let total = inputs.iter().try_fold(Amount::ZERO, |sum, input| sum.checked_add(input.amount))
        .context("Lightning input total overflow")?;
    let mut low = 1_u64;
    let mut high = maximum.unwrap_or(total).min(total).to_sat();
    let mut best = None;
    for _ in 0..u64::BITS {
        if low > high { break; }
        let amount = low + (high - low) / 2;
        let fee = fees.calculate(Amount::from_sat(amount), inputs.iter().copied())
            .context("Lightning fee overflow")?;
        if Amount::from_sat(amount).checked_add(fee).is_some_and(|gross| gross <= total) {
            best = Some((Amount::from_sat(amount), fee));
            low = amount.checked_add(1).context("Lightning amount overflow")?;
        } else {
            high = amount - 1;
        }
    }
    best.context("No positive Lightning payment fits the available inputs")
}

/// Result of a fee estimation containing the total cost, fee amount, and VTXOs used. It's very
/// important to consider that fees can change over time, so you should expect to renew this
/// estimate frequently when presenting this information to users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeeEstimate {
	/// The total amount including fees.
	pub gross_amount: Amount,
	/// The fee amount charged by the server.
	pub fee: Amount,
	/// The amount excluding fees. For sends, this is the amount the recipient
	/// receives. For receives, this is the amount the user gets.
	pub net_amount: Amount,
	/// The VTXOs that would be used for this operation, if necessary.
	pub vtxos_spent: Vec<VtxoId>,
}

impl FeeEstimate {
	/// Input order is not part of a confirmed quote; amounts and exact inputs are.
	pub fn matches_confirmed_quote(&self, current: &Self) -> bool {
		let mut expected = self.vtxos_spent.clone();
		let mut actual = current.vtxos_spent.clone();
		expected.sort_unstable();
		actual.sort_unstable();
		self.gross_amount == current.gross_amount && self.fee == current.fee
			&& self.net_amount == current.net_amount && expected == actual
	}

	pub fn new(
		gross_amount: Amount,
		fee: Amount,
		net_amount: Amount,
		vtxos_spent: Vec<VtxoId>,
	) -> Self {
		Self {
			gross_amount,
			fee,
			net_amount,
			vtxos_spent,
		}
	}
}

#[cfg(test)]
mod keychat_quote_tests {
	use super::*;
	use std::str::FromStr;

    #[test]
    fn maximum_lightning_fixed_inputs_rounding_and_mixed_expiry() {
        use ark::fees::{LightningSendFees, PpmExpiryFeeEntry, PpmFeeRate};
        let fees = LightningSendFees {
            min_fee: Amount::from_sat(2), base_fee: Amount::from_sat(1),
            ppm_expiry_table: vec![
                PpmExpiryFeeEntry { expiry_blocks_threshold: 0, ppm: PpmFeeRate(10_000) },
                PpmExpiryFeeEntry { expiry_blocks_threshold: 100, ppm: PpmFeeRate(1_001) },
            ],
        };
        let inputs = vec![
            VtxoFeeInfo { amount: Amount::from_sat(1_001), expiry_blocks: 10 },
            VtxoFeeInfo { amount: Amount::from_sat(2_003), expiry_blocks: 110 },
        ];
        let total = Amount::from_sat(3_004);
        let (amount, fee) = maximum_lightning_amount(&fees, &inputs, None).unwrap();
        assert!(amount + fee <= total);
        let next = amount + Amount::ONE_SAT;
        assert!(next + fees.calculate(next, inputs).unwrap() > total);
        assert!(maximum_lightning_amount(&fees, &[], None).is_err());
        assert!(maximum_lightning_amount(&fees, &[VtxoFeeInfo {
            amount: Amount::ONE_SAT, expiry_blocks: 10,
        }], None).is_err());
    }

	#[test]
	fn confirmed_quote_requires_exact_amounts_and_inputs_but_not_input_order() {
		let first = VtxoId::from_str(&format!("{}:0", "11".repeat(32))).unwrap();
		let second = VtxoId::from_str(&format!("{}:1", "22".repeat(32))).unwrap();
		let quote = FeeEstimate::new(Amount::from_sat(102), Amount::from_sat(2),
			Amount::from_sat(100), vec![first, second]);
		let mut reordered = quote.clone();
		reordered.vtxos_spent.reverse();
		assert!(quote.matches_confirmed_quote(&reordered));
		for changed in [
			FeeEstimate { fee: Amount::from_sat(3), ..quote.clone() },
			FeeEstimate { gross_amount: Amount::from_sat(103), ..quote.clone() },
			FeeEstimate { net_amount: Amount::from_sat(99), ..quote.clone() },
			FeeEstimate { vtxos_spent: vec![first], ..quote.clone() },
			FeeEstimate { vtxos_spent: vec![first, first], ..quote.clone() },
		] {
			assert!(!quote.matches_confirmed_quote(&changed));
		}
	}
}

impl Wallet {
	/// Estimate fees for a board operation. `FeeEstimate::net_amount` will be the amount of the
	/// newly boarded VTXO. Note: This doesn't include the onchain cost of creating the chain
	/// anchor transaction.
	pub async fn estimate_board_offchain_fee(
		&self,
		board_amount: Amount,
	) -> anyhow::Result<FeeEstimate> {
		let (_, ark_info) = self.require_server().await?;

		if board_amount < ark_info.min_board_amount {
			bail!("board amount of {} does not meet minimum value of {}",
				board_amount, ark_info.min_board_amount,
			);
		}
		if let Some(max) = ark_info.max_vtxo_amount {
			if board_amount > max {
				bail!("board amount of {} exceeds maximum value of {}", board_amount, max);
			}
		}

		let fee = ark_info.fees.board.calculate(board_amount).context("fee overflowed")?;
		let net_amount = board_amount.checked_sub(fee).unwrap_or(Amount::ZERO);

		Ok(FeeEstimate::new(board_amount, fee, net_amount, vec![]))
	}

	/// Estimate fees for an arkoor payment operation. Currently, this is a no-op as the server
	/// does not charge any fees for arkoor payments.
	pub async fn estimate_arkoor_payment_fee(&self, amount: Amount) -> anyhow::Result<FeeEstimate> {
		let zero_fee = Amount::ZERO;
		let inputs = match self.select_any_vtxos_to_cover(amount).await {
			Ok(inputs) => inputs,
			Err(_) => {
				// We choose to ignore every error, even those which are not due to insufficient
				// funds.
				vec![]
			},
		};

		let vtxo_ids = inputs.into_iter().map(|v| v.id()).collect();
		Ok(FeeEstimate::new(amount, zero_fee, amount, vtxo_ids))
	}

	/// Estimate fees for a lightning receive operation. `FeeEstimate::gross_amount` is the
	/// lightning payment amount, `FeeEstimate::net_amount` is how much the end user will receive.
	pub async fn estimate_lightning_receive_fee(
		&self,
		amount: Amount,
	) -> anyhow::Result<FeeEstimate> {
		let (_, ark_info) = self.require_server().await?;

		if let Some(max) = ark_info.max_vtxo_amount {
			if amount > max {
				bail!("amount of {} exceeds maximum value of {}", amount, max);
			}
		}

		let fee = ark_info.fees.lightning_receive.calculate(amount).context("fee overflowed")?;
		let net_amount = amount.checked_sub(fee).unwrap_or(Amount::ZERO);

		Ok(FeeEstimate::new(amount, fee, net_amount, vec![]))
	}

	/// Estimate fees for a lightning send operation. `FeeEstimate::net_amount` is the amount to be
	/// paid to a given invoice/address.
	///
	/// Uses the same iterative approach as `make_lightning_payment` to account for
	/// VTXO expiry-based fees.
	///
	/// If the wallet is lacking enough funds to send `amount` via lightning, then the estimate will
	/// be the maximum possible fee, assuming the user acquires enough funds to cover the payment.
	pub async fn estimate_lightning_send_fee(&self, amount: Amount) -> anyhow::Result<FeeEstimate> {
		let (_, ark_info) = self.require_server().await?;

		let (inputs, fee) = match self.select_any_vtxos_to_cover_with_fee(
			amount,
			|a, v| ark_info.fees.lightning_send.calculate(a, v).context("fee overflowed"),
		).await {
			Ok((inputs, fee)) => (inputs, fee),
			Err(_) => {
				// We choose to ignore every error, even those which are not due to insufficient
				// funds.
				let info = [VtxoFeeInfo { amount, expiry_blocks: u32::MAX }];
				let fee = ark_info.fees.lightning_send.calculate(amount, info)
					.context("fee overflowed")?;
				(Vec::new(), fee)
			},
		};
		let total_cost = amount.checked_add(fee).unwrap_or(Amount::MAX);
		let vtxo_ids = inputs.into_iter().map(|v| v.id()).collect();

		Ok(FeeEstimate::new(total_cost, fee, amount, vtxo_ids))
	}

    /// Quote a single maximum Lightning payment using the current spend policy.
    /// A full fixed-snapshot solve avoids opaque amount-dependent input searches.
    /// It never accepts the indicative empty-input fallback.
    pub async fn estimate_maximum_lightning_send(&self, maximum: Option<Amount>) -> anyhow::Result<FeeEstimate> {
        let (_, info) = self.require_server().await?;
        let tip = self.inner.chain.tip().await?;
        let selection = self.spend_input_selection().await?;
        anyhow::ensure!(selection.max_inputs.is_none(), "Maximum Lightning quote does not support an input-count limit");
        let inputs = selection.eligible_inputs(self.spendable_vtxos().await?);
        let fee_inputs = inputs.iter().map(|input| VtxoFeeInfo::from_vtxo_and_tip(input, tip))
            .collect::<Vec<_>>();
        let (amount, _) = maximum_lightning_amount(&info.fees.lightning_send, &fee_inputs, maximum)?;
        // Require the existing confirmed-payment selector to realize this exact
        // amount. A policy/rounding incompatibility is an error, never a guessed
        // smaller amount. This also retains the final exact executable VTXO set.
        let (selected, fee) = selection.fee_scheme(tip, |amount, vtxos| {
            info.fees.lightning_send.calculate(amount, vtxos).context("Lightning fee overflow")
        }).select(inputs, amount)?;
        anyhow::ensure!(!selected.is_empty(), "No spendable Lightning inputs");
        let gross = amount.checked_add(fee).context("Lightning amount overflow")?;
        let selected_total = selected.iter().try_fold(Amount::ZERO, |sum, input| sum.checked_add(input.amount()))
            .context("Lightning input total overflow")?;
        anyhow::ensure!(gross <= selected_total, "Maximum Lightning quote is not funded");
        Ok(FeeEstimate::new(gross, fee, amount, selected.into_iter().map(|v| v.id()).collect()))
    }

	/// Estimate fees for an offboard operation. `FeeEstimate::net_amount` is the onchain amount the
	/// user can expect to receive by offboarding `FeeEstimate::vtxos_used`.
	pub async fn estimate_offboard<G>(
		&self,
		address: &bitcoin::Address,
		vtxos: impl IntoIterator<Item = impl AsRef<Vtxo<G>>>,
	) -> anyhow::Result<FeeEstimate> {
		let (srv, ark_info) = self.require_server().await?;
		let offboard_feerate = srv.offboard_feerate().await?;
		let script_buf = address.script_pubkey();
		let current_height = self.inner.chain.tip().await?;

		let vtxos = vtxos.into_iter();
		let capacity = vtxos.size_hint().1.unwrap_or(vtxos.size_hint().0);
		let mut vtxo_ids = Vec::with_capacity(capacity);
		let mut fee_info = Vec::with_capacity(capacity);
		let mut amount = Amount::ZERO;
		for vtxo in vtxos {
			let vtxo = vtxo.as_ref();
			vtxo_ids.push(vtxo.id());
			fee_info.push(VtxoFeeInfo::from_vtxo_and_tip(vtxo, current_height));
			amount = amount + vtxo.amount();
		}

		let fee = ark_info.fees.offboard.calculate(
			&script_buf,
			amount,
			offboard_feerate,
			fee_info,
		).context("Error whilst calculating offboard fee")?;

		let net_amount = amount.checked_sub(fee).unwrap_or(Amount::ZERO);
		Ok(FeeEstimate::new(amount, fee, net_amount, vtxo_ids))
	}

	/// Estimate fees for offboarding the entire Ark balance to a given address.
	/// Uses the same fee calculation as `offboard_all`.
	pub async fn estimate_offboard_all(
		&self,
		address: &bitcoin::Address,
	) -> anyhow::Result<FeeEstimate> {
		let vtxos = self.spendable_vtxos().await?;
		self.estimate_offboard(address, &vtxos).await
	}

	/// Estimate fees for a refresh operation (round participation). `FeeEstimate::net_amount` is
	/// the sum of the newly refreshed VTXOs.
	pub async fn estimate_refresh_fee<G>(
		&self,
		vtxos: impl IntoIterator<Item = impl AsRef<Vtxo<G>>>,
	) -> anyhow::Result<FeeEstimate> {
		let (_, ark_info) = self.require_server().await?;
		let current_height = self.inner.chain.tip().await?;

		let vtxos = vtxos.into_iter();
		let capacity = vtxos.size_hint().1.unwrap_or(vtxos.size_hint().0);
		let mut vtxo_ids = Vec::with_capacity(capacity);
		let mut vtxo_fee_infos = Vec::with_capacity(capacity);
		let mut total_amount = Amount::ZERO;
		for vtxo in vtxos.into_iter() {
			let vtxo = vtxo.as_ref();
			vtxo_ids.push(vtxo.id());
			vtxo_fee_infos.push(VtxoFeeInfo::from_vtxo_and_tip(vtxo, current_height));
			total_amount = total_amount + vtxo.amount();
		}

		if let Some(max) = ark_info.max_vtxo_amount {
			if total_amount > max {
				bail!("total refresh amount of {} exceeds maximum value of {}", total_amount, max);
			}
		}

		// Calculate refresh fees
		let fee = ark_info.fees.refresh.calculate(vtxo_fee_infos).context("fee overflowed")?;
		let output_amount = total_amount.checked_sub(fee).unwrap_or(Amount::ZERO);
		Ok(FeeEstimate::new(total_amount, fee, output_amount, vtxo_ids))
	}

	/// Estimate fees for a send-onchain operation. `FeeEstimate::net_amount` is the onchain amount
	/// the user will receive and `FeeEstimate::gross_amount` is the offchain amount the user will
	/// pay using `FeeEstimate::vtxos_used`.
	///
	/// Uses the same input selection as `send_onchain`, so the estimate accounts for VTXO
	/// expiry-based fees and skips the VTXOs the send would skip, such as those at the server's
	/// exit depth limit.
	///
	/// If the wallet is lacking enough funds to send `amount` onchain, then the estimate will be
	/// the maximum possible fee, assuming the user acquires enough funds to cover the payment.
	pub async fn estimate_send_onchain(
		&self,
		address: &bitcoin::Address,
		amount: Amount,
	) -> anyhow::Result<FeeEstimate> {
		let (srv, ark_info) = self.require_server().await?;
		let offboard_feerate = srv.offboard_feerate().await?;
		let script_buf = address.script_pubkey();

		let (inputs, fee) = match self.select_send_onchain_inputs(address, amount, offboard_feerate).await {
			Ok(selection) => selection,
			Err(_) => {
				let info = [VtxoFeeInfo { amount, expiry_blocks: u32::MAX }];
				let fee = ark_info.fees.offboard.calculate(
					&script_buf, amount, offboard_feerate, info,
				).context("fee overflowed")?;
				(Vec::new(), fee)
			}
		};

		let total_cost = amount.checked_add(fee).unwrap_or(Amount::MAX);
		let vtxo_ids = inputs.into_iter().map(|v| v.id()).collect();

		Ok(FeeEstimate::new(total_cost, fee, amount, vtxo_ids))
	}

	/// Executable quote. Unlike the indicative API, selection failures are
	/// preserved and the exact same planner is used when confirming a send.
	pub async fn quote_send_onchain(
		&self, address: &bitcoin::Address, amount: Amount,
	) -> anyhow::Result<FeeEstimate> {
		let (srv, _) = self.require_server().await?;
		let rate = srv.offboard_feerate().await?;
		let (inputs, fee) = self.select_send_onchain_inputs(address, amount, rate).await?;
		Ok(FeeEstimate::new(
			amount.checked_add(fee).context("payment amount overflow")?, fee, amount,
			inputs.iter().map(|v| v.id()).collect(),
		))
	}

	pub(crate) async fn select_send_onchain_inputs(
		&self, address: &bitcoin::Address, amount: Amount, rate: bitcoin::FeeRate,
	) -> anyhow::Result<(Vec<crate::WalletVtxo>, Amount)> {
		let dust = address.script_pubkey().minimal_non_dust();
		if amount < dust || amount > Amount::MAX_MONEY {
			bail!("invalid onchain payment amount");
		}
		let (srv, info) = self.require_server().await?;
		let script = address.script_pubkey();
		let tip = self.chain().tip().await?;
		self.spend_input_selection().await?
			.expires_after(tip)
			.max_inputs(srv.ark_info().await.max_offboard_inputs)
			.fee_scheme(tip, |a, v| {
				info.fees.offboard.calculate(&script, a, rate, v)
					.ok_or_else(|| anyhow!("failed to calculate offboard fee"))
			})
			.select(self.spendable_vtxos().await?, amount)
	}

	/// Estimate the onchain fees to unilaterally (emergency) exit the given VTXOs.
	///
	/// This is a thin wrapper over [crate::exit::Exit::estimate_emergency_exit_fee]; see it for the
	/// meaning of the returned breakdown and the parameters.
	/// Estimate using real confirmed funding coins, preserving Keychat readiness.
	pub async fn estimate_emergency_exit_fee_with_funding(
		&self, vtxos: &[VtxoId], fee_rate: Option<bitcoin::FeeRate>,
		destination: Option<bitcoin::Address>,
	) -> anyhow::Result<crate::exit::ExitFeeEstimate, crate::exit::ExitError> {
		self.exit_mgr().estimate_emergency_exit_fee_with_funding(vtxos, self, fee_rate, destination).await
	}

	pub async fn estimate_emergency_exit_fee(
		&self,
		vtxos: &[VtxoId],
		fee_rate: Option<bitcoin::FeeRate>,
		destination: Option<bitcoin::Address>,
		fee_margin: Option<f64>,
	) -> anyhow::Result<crate::exit::ExitFeeEstimate, crate::exit::ExitError> {
		self.exit_mgr()
			.estimate_emergency_exit_fee(vtxos, self, fee_rate, destination, fee_margin)
			.await
	}
}
