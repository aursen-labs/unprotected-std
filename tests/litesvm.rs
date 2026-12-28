//! Execution tests for the std layer under LiteSVM: the fixture program and
//! vault example are assembled with `unprotected-std build` (so `sbpf` must be on
//! PATH — the tests self-skip otherwise) and then driven through the real
//! runtime. This is the only place the sha256 PDA recipe, the PDA-signed
//! CreateAccount, and the dispatch/validation macros are *executed* rather
//! than assembled.

use {
    litesvm::LiteSVM,
    solana_account::Account,
    solana_clock::Clock,
    solana_epoch_schedule::EpochSchedule,
    solana_instruction::{AccountMeta, Instruction},
    solana_last_restart_slot::LastRestartSlot,
    solana_message::Message,
    solana_program_error::ProgramError,
    solana_pubkey::Pubkey,
    solana_rent::Rent,
    solana_system_interface::program as system_program,
    solana_transaction::Transaction,
    solana_transaction_error::TransactionError,
    std::{env, fs, path::Path, process::Command, sync::OnceLock},
};

const PROGRAM_ID: Pubkey = Pubkey::new_from_array([7u8; 32]);
const OWNER: Pubkey = Pubkey::new_from_array([9u8; 32]);
const INIT: u8 = 0;
const CHECK: u8 = 1;
const INIT_PUSH: u8 = 2;
const VAULT_LAMPORTS: u64 = 10_000_000;

/// Assemble one source file as a `vault` program in a scratch project and
/// return its ELF, or `None` when `sbpf` is not installed.
fn build_program(tag: &str, config: &Path, source: &Path) -> Option<Vec<u8>> {
    if Command::new("sbpf").arg("--version").output().is_err() {
        assert!(
            env::var_os("CI").is_none(),
            "sbpf must be on PATH in CI (refusing to silently skip execution tests)"
        );
        eprintln!("skipped: sbpf not on PATH");
        return None;
    }
    let dir = env::temp_dir().join(format!("unprotected-std-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src/vault")).unwrap();
    fs::copy(config, dir.join("unprotected-std.toml")).unwrap();
    fs::copy(source, dir.join("src/vault/vault.s")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_unprotected-std"))
        .arg("build")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "unprotected-std build failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let elf = fs::read(dir.join("deploy/vault.so")).unwrap();
    let _ = fs::remove_dir_all(&dir);
    Some(elf)
}

/// Built once: tests run in parallel and would race on the scratch project.
fn build_fixture() -> Option<&'static [u8]> {
    static ELF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ELF.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture = root.join("tests/litesvm");
        build_program(
            "litesvm",
            &fixture.join("unprotected-std.toml"),
            &fixture.join("src/vault/vault.s"),
        )
    })
    .as_deref()
}

fn build_vault_example() -> Option<Vec<u8>> {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/vault");
    build_program(
        "vault-example",
        &example.join("unprotected-std.toml"),
        &example.join("vault.s"),
    )
}

fn setup(elf: &[u8]) -> LiteSVM {
    // Enable the hash fixture’s BLAKE3 syscall before installing builtins.
    let mut features = LiteSVM::mainnet_feature_set();
    features.activate(&agave_feature_set::blake3_syscall_enabled::id(), 0);
    let mut svm = LiteSVM::default()
        .with_feature_set(features)
        .with_builtins()
        .with_sysvars()
        // Fixtures use fixed keys. Message signer privileges still apply.
        .with_sigverify(false);
    svm.add_program(PROGRAM_ID, elf).unwrap();
    svm
}

struct Execution {
    program_result: Result<(), ProgramError>,
    accounts: Vec<(Pubkey, Account)>,
    return_data: Vec<u8>,
    compute_units_consumed: u64,
    logs: Vec<String>,
}

impl Execution {
    fn get_account(&self, key: &Pubkey) -> Option<&Account> {
        self.accounts
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, account)| account)
    }
}

fn run(base: &LiteSVM, ix: &Instruction, accounts: &[(Pubkey, Account)]) -> Execution {
    simulate(base, std::slice::from_ref(ix), accounts)
}

fn simulate(
    base: &LiteSVM,
    instructions: &[Instruction],
    accounts: &[(Pubkey, Account)],
) -> Execution {
    // Each case supplies its own initial state. Keep fees separate from tested balances.
    let mut svm = base.clone();
    let payer = Pubkey::new_unique();

    for (key, account) in accounts {
        svm.set_account(*key, account.clone()).unwrap();
    }
    let message = Message::new_with_blockhash(instructions, Some(&payer), &svm.latest_blockhash());
    // Spend the entire balance so extreme rent thresholds cannot invalidate the payer.
    let fee = u64::from(message.header.num_required_signatures) * 5_000;
    svm.set_account(payer, wallet(fee)).unwrap();
    let (program_result, accounts, meta) =
        match svm.simulate_transaction(Transaction::new_unsigned(message)) {
            Ok(info) => (
                Ok(()),
                info.post_accounts
                    .into_iter()
                    .map(|(key, account)| (key, account.into()))
                    .collect(),
                info.meta,
            ),
            Err(failure) => {
                let TransactionError::InstructionError(index, error) = failure.err else {
                    panic!("transaction failed: {failure:?}");
                };
                assert_eq!(
                    usize::from(index),
                    instructions.len() - 1,
                    "{:?}",
                    failure.meta.logs
                );
                (
                    Err(ProgramError::try_from(error)
                        .unwrap_or_else(|e| panic!("{e:?}: {:?}", failure.meta.logs))),
                    vec![],
                    failure.meta,
                )
            }
        };
    Execution {
        program_result,
        accounts,
        return_data: meta.return_data.data,
        compute_units_consumed: meta.compute_units_consumed,
        logs: meta.logs,
    }
}

fn wallet(lamports: u64) -> Account {
    Account {
        lamports,
        owner: system_program::ID,
        ..Account::default()
    }
}

fn instruction(data: Vec<u8>, owner_signs: bool, vault: Pubkey) -> Instruction {
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(OWNER, owner_signs),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(system_program::ID, false),
        ],
        data,
    }
}

#[test]
fn vault_example_dispatches_deposit() {
    let Some(elf) = build_vault_example() else {
        return;
    };
    let svm = setup(&elf);
    let vault = Pubkey::new_from_array([3u8; 32]);
    let owner_lamports = 2_000_000;
    let amount = 923_456u64;
    let accounts = vec![(OWNER, wallet(owner_lamports)), (vault, wallet(0))];
    let mut data = vec![0];
    data.extend_from_slice(&amount.to_le_bytes());

    let result = run(&svm, &instruction(data.clone(), true, vault), &accounts);
    assert_eq!(result.program_result, Ok(()), "deposit: {:?}", result.logs);
    assert_eq!(result.get_account(&vault).unwrap().lamports, amount);
    assert_eq!(
        result.get_account(&OWNER).unwrap().lamports,
        owner_lamports - amount
    );

    // Truncated instruction data (1 byte instead of 9) rejected
    let res = run(&svm, &instruction(vec![0], true, vault), &accounts);
    assert_eq!(
        res.program_result,
        Err(ProgramError::InvalidInstructionData)
    );

    // Too few accounts rejected
    let mut short_ix = instruction(data.clone(), true, vault);
    short_ix.accounts.pop();
    let res = run(&svm, &short_ix, &accounts[..2]);
    assert_eq!(res.program_result, Err(ProgramError::NotEnoughAccountKeys));

    // Forged system program rejected
    let fake_sys = Pubkey::new_from_array([0x55u8; 32]);
    let mut bad_sys_ix = instruction(data, true, vault);
    bad_sys_ix.accounts[2] = AccountMeta::new_readonly(fake_sys, false);
    let mut bad_sys_accts = accounts;
    bad_sys_accts.push((fake_sys, svm.get_account(&system_program::ID).unwrap()));
    let res = run(&svm, &bad_sys_ix, &bad_sys_accts);
    assert_eq!(res.program_result, Err(ProgramError::IncorrectProgramId));
}

/// The STD_CPI_BEGIN / PUSH / INVOKE builder does the same PDA-signed
/// CreateAccount as STD_SYS_CREATE_ACCOUNT: same account, same bump.
#[test]
fn cpi_builder_matches_create_account() {
    let Some(elf) = build_fixture() else { return };
    let svm = setup(elf);
    let (vault, bump) = Pubkey::find_program_address(&[b"vault", OWNER.as_ref()], &PROGRAM_ID);
    let accounts = vec![(OWNER, wallet(1_000_000_000)), (vault, wallet(0))];

    let mut created = Vec::new();
    for disc in [INIT, INIT_PUSH] {
        let result = run(&svm, &instruction(vec![disc], true, vault), &accounts);
        assert_eq!(
            result.program_result,
            Ok(()),
            "disc {disc}: {:?}",
            result.logs
        );
        eprintln!("disc {disc}: {} CU", result.compute_units_consumed);
        created.push(result.get_account(&vault).unwrap().clone());
    }
    assert_eq!(created[1].owner, PROGRAM_ID);
    assert_eq!(created[1].lamports, VAULT_LAMPORTS);
    assert_eq!(created[1].data.len(), 41);
    assert_eq!(created[1].data[40], bump);
    assert_eq!(created[0], created[1]);

    // the vault is pushed as signer, but only its seeds can make that true
    let impostor = Pubkey::new_from_array([3u8; 32]);
    let accounts = vec![(OWNER, wallet(1_000_000_000)), (impostor, wallet(0))];
    let result = run(
        &svm,
        &instruction(vec![INIT_PUSH], true, impostor),
        &accounts,
    );
    assert_eq!(result.program_result, Err(ProgramError::InvalidSeeds));
}

#[test]
fn init_then_check_runs_end_to_end() {
    let Some(elf) = build_fixture() else { return };
    let svm = setup(elf);
    let (vault, bump) = Pubkey::find_program_address(&[b"vault", OWNER.as_ref()], &PROGRAM_ID);

    // init: canonical-bump find, PDA-signed CreateAccount, bump stored
    let accounts = vec![(OWNER, wallet(1_000_000_000)), (vault, wallet(0))];
    let result = run(&svm, &instruction(vec![INIT], true, vault), &accounts);
    assert_eq!(result.program_result, Ok(()), "init: {:?}", result.logs);
    let created = result.get_account(&vault).unwrap();
    assert_eq!(
        created.owner, PROGRAM_ID,
        "vault owned by the program after create"
    );
    assert_eq!(created.lamports, VAULT_LAMPORTS);
    assert_eq!(created.data.len(), 41);
    assert_eq!(created.data[40], bump, "stored bump is the canonical one");
    let init_cu = result.compute_units_consumed;

    // check: stored-bump verify via the sha256 recipe, then a transfer
    let amount: u64 = 123_456;
    let mut data = vec![CHECK];
    data.extend_from_slice(&amount.to_le_bytes());
    let accounts = vec![
        (OWNER, result.get_account(&OWNER).unwrap().clone()),
        (vault, created.clone()),
    ];
    let result = run(&svm, &instruction(data.clone(), true, vault), &accounts);
    assert_eq!(result.program_result, Ok(()), "check: {:?}", result.logs);
    assert_eq!(
        result.get_account(&vault).unwrap().lamports,
        VAULT_LAMPORTS + amount
    );
    let check_cu = result.compute_units_consumed;
    eprintln!("compute units: init {init_cu}, check {check_cu}");
    assert!(
        check_cu < init_cu,
        "the hash-based check must be cheaper than the syscall find"
    );

    // wrong account for the same seeds: the recomputed hash does not match
    let impostor = Pubkey::new_from_array([3u8; 32]);
    let mut fake = created.clone();
    fake.lamports = VAULT_LAMPORTS;
    let accounts = vec![(OWNER, wallet(1_000_000_000)), (impostor, fake)];
    let result = run(&svm, &instruction(data.clone(), true, impostor), &accounts);
    assert_eq!(result.program_result, Err(ProgramError::InvalidSeeds));

    // wrong stored bump: same account, hash of a different bump
    let mut tampered = created.clone();
    tampered.data[40] = bump.wrapping_add(1);
    let accounts = vec![(OWNER, wallet(1_000_000_000)), (vault, tampered)];
    let result = run(&svm, &instruction(data, true, vault), &accounts);
    assert_eq!(result.program_result, Err(ProgramError::InvalidSeeds));

    // init without the owner's signature: STD_REQUIRE_SIGNER exits
    let accounts = vec![(OWNER, wallet(1_000_000_000)), (vault, wallet(0))];
    let result = run(&svm, &instruction(vec![INIT], false, vault), &accounts);
    assert_eq!(
        result.program_result,
        Err(ProgramError::MissingRequiredSignature)
    );

    // Empty data and unknown one-byte discriminators are owned by DISPATCH.
    let result = run(&svm, &instruction(vec![], true, vault), &accounts);
    assert_eq!(
        result.program_result,
        Err(ProgramError::InvalidInstructionData)
    );

    let result = run(&svm, &instruction(vec![9], true, vault), &accounts);
    assert_eq!(
        result.program_result,
        Err(ProgramError::InvalidInstructionData)
    );
}

// ============================================================================
// Comprehensive execution tests for the full std library
// ============================================================================

const ECHO_PROGRAM_ID: Pubkey = Pubkey::new_from_array([8u8; 32]);

fn build_stdlib_fixture() -> Option<&'static [u8]> {
    static ELF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ELF.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture = root.join("tests/litesvm");
        build_program(
            "stdlib",
            &fixture.join("unprotected-std.toml"),
            &fixture.join("src/stdlib/stdlib.s"),
        )
    })
    .as_deref()
}

fn build_echo_fixture() -> Option<&'static [u8]> {
    static ELF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ELF.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture = root.join("tests/litesvm");
        build_program(
            "echo",
            &fixture.join("unprotected-std.toml"),
            &fixture.join("src/echo/echo.s"),
        )
    })
    .as_deref()
}

fn build_dispatch8_fixture() -> Option<&'static [u8]> {
    static ELF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ELF.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture = root.join("tests/litesvm");
        build_program(
            "dispatch8",
            &fixture.join("unprotected-std.toml"),
            &fixture.join("src/dispatch8/dispatch8.s"),
        )
    })
    .as_deref()
}

fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn dispatch8_routes_and_rejects() {
    let Some(elf) = build_dispatch8_fixture() else {
        return;
    };
    let svm = setup(elf);

    let alpha = 0x1122334455667788u64.to_le_bytes().to_vec();
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data: alpha,
        },
        &[],
    );
    assert_eq!(res.program_result, Ok(()));
    assert_eq!(res.return_data, vec![0xaa]);

    let mut beta = 0xaabbccddeeff0011u64.to_le_bytes().to_vec();
    beta.extend_from_slice(&[1, 2, 3]);
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data: beta,
        },
        &[],
    );
    assert_eq!(res.program_result, Ok(()));
    // ix_beta returns r0, which must be ix_data_len (11), not the discriminator.
    assert_eq!(res.return_data, vec![11]);

    // Too short (< 8 bytes) rejected
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data: vec![1, 2, 3, 4, 5, 6, 7],
        },
        &[],
    );
    assert_eq!(
        res.program_result,
        Err(ProgramError::InvalidInstructionData)
    );

    // Unknown 8-byte discriminator rejected
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data: 0xdeadbeefcafebabeu64.to_le_bytes().to_vec(),
        },
        &[],
    );
    assert_eq!(
        res.program_result,
        Err(ProgramError::InvalidInstructionData)
    );
}

#[test]
fn stdlib_assert_guards() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let svm = setup(elf);

    let data_key = Pubkey::new_from_array([10u8; 32]);
    let sys_owned = Pubkey::new_from_array([11u8; 32]);
    let mut owned_acct = Account {
        lamports: 1_000_000,
        data: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        owner: PROGRAM_ID,
        ..Account::default()
    };

    let make_ix = |mode: u8, extra_len: usize, dup: bool, drop_last: bool| {
        let mut data = vec![0u8, mode];
        data.resize(2 + extra_len, 0);
        let mut metas = vec![
            AccountMeta::new(data_key, false),
            AccountMeta::new(if dup { data_key } else { sys_owned }, false),
            AccountMeta::new_readonly(system_program::ID, false),
        ];
        if drop_last {
            metas.pop();
        }
        Instruction {
            program_id: PROGRAM_ID,
            accounts: metas,
            data,
        }
    };

    let accounts = vec![(data_key, owned_acct.clone()), (sys_owned, wallet(1_000))];

    // Valid mode 0 (all base guards + exact ix len 10)
    let res = run(&svm, &make_ix(0, 8, false, false), &accounts);
    assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);

    // Valid mode 2 (DISC8 == 0x0807060504030201)
    let res = run(&svm, &make_ix(2, 8, false, false), &accounts);
    assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);

    // Wrong DISC8 fails
    let mut bad_disc = accounts.clone();
    bad_disc[0].1.data[0] = 0xff;
    let res = run(&svm, &make_ix(2, 8, false, false), &bad_disc);
    assert_eq!(res.program_result, Err(ProgramError::InvalidAccountData));

    // Valid mode 1 (DISC1 == 0x42)
    owned_acct.data[0] = 0x42;
    let mut disc1_accts = accounts.clone();
    disc1_accts[0].1 = owned_acct.clone();
    let res = run(&svm, &make_ix(1, 8, false, false), &disc1_accts);
    assert_eq!(res.program_result, Ok(()));

    // Too few accounts fails STD_REQUIRE_NUM_ACCOUNTS
    let res = run(&svm, &make_ix(0, 8, false, true), &accounts[..2]);
    assert_eq!(res.program_result, Err(ProgramError::NotEnoughAccountKeys));

    // Duplicate account fails STD_REQUIRE_KEY_NEQ
    let res = run(&svm, &make_ix(0, 8, true, false), &accounts);
    assert_eq!(res.program_result, Err(ProgramError::InvalidArgument));

    // Wrong ix_data exact length fails STD_REQUIRE_IX_DATA_LEN
    let res = run(&svm, &make_ix(0, 4, false, false), &accounts);
    assert_eq!(
        res.program_result,
        Err(ProgramError::InvalidInstructionData)
    );

    // Short account data (< 8 bytes) fails STD_REQUIRE_DATA_LEN_MIN
    let mut short_accts = accounts.clone();
    short_accts[0].1.data = vec![1, 2, 3];
    let res = run(&svm, &make_ix(0, 8, false, false), &short_accts);
    assert_eq!(res.program_result, Err(ProgramError::AccountDataTooSmall));

    // Wrong owner on system-owned account fails STD_REQUIRE_SYSTEM_OWNER
    let mut bad_owner = accounts;
    bad_owner[1].1.owner = PROGRAM_ID;
    let res = run(&svm, &make_ix(0, 8, false, false), &bad_owner);
    assert_eq!(res.program_result, Err(ProgramError::IllegalOwner));
}

#[test]
fn stdlib_ids_match_solana_pubkeys() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let svm = setup(elf);

    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data: vec![1],
        },
        &[],
    );
    assert_eq!(res.program_result, Ok(()));
    assert_eq!(res.return_data.len(), 11 * 32);

    let expected: [&str; 11] = [
        "11111111111111111111111111111111",
        "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
        "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
        "SysvarC1ock11111111111111111111111111111111",
        "SysvarRent111111111111111111111111111111111",
        "Sysvar1nstructions1111111111111111111111111",
        "SysvarEpochSchedu1e111111111111111111111111",
        "BPFLoaderUpgradeab1e11111111111111111111111",
        "ComputeBudget111111111111111111111111111111",
        "NativeLoader1111111111111111111111111111111",
    ];
    for (i, b58) in expected.iter().enumerate() {
        let want: Pubkey = b58.parse().unwrap();
        let got = Pubkey::new_from_array(res.return_data[i * 32..(i + 1) * 32].try_into().unwrap());
        assert_eq!(got, want, "ID mismatch at index {i} ({b58})");
    }

    // Also test STD_REQUIRE_TOKEN_PROGRAM / _TOKEN_2022_PROGRAM / _ATA_PROGRAM
    let tok: Pubkey = expected[1].parse().unwrap();
    let tok22: Pubkey = expected[2].parse().unwrap();
    let ata: Pubkey = expected[3].parse().unwrap();
    let ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(tok, false),
            AccountMeta::new_readonly(tok22, false),
            AccountMeta::new_readonly(ata, false),
        ],
        data: vec![2],
    };
    let accts = vec![(tok, wallet(1)), (tok22, wallet(1)), (ata, wallet(1))];
    let res = run(&svm, &ix, &accts);
    assert_eq!(res.program_result, Ok(()));

    // Swapping token and ata fails
    let bad_ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(ata, false),
            AccountMeta::new_readonly(tok22, false),
            AccountMeta::new_readonly(tok, false),
        ],
        data: vec![2],
    };
    let res = run(&svm, &bad_ix, &accts);
    assert_eq!(res.program_result, Err(ProgramError::IncorrectProgramId));
}

#[test]
fn stdlib_struct_offsets_and_alignment() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let svm = setup(elf);

    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data: vec![3],
        },
        &[],
    );
    assert_eq!(res.program_result, Ok(()));
    let out: Vec<u64> = (0..8)
        .map(|i| read_u64_le(&res.return_data, i * 8))
        .collect();
    // Packed: 0, 1, 33, size 34
    // Aligned starting at 8: A=8 (len 1 -> 9), B aligned 4 = 12 (len 4 -> 16), C aligned 8 = 16 (len 8 -> 24)
    assert_eq!(out, vec![0, 1, 33, 34, 8, 12, 16, 24]);
}

#[test]
fn stdlib_mem_inline_and_syscalls() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let svm = setup(elf);

    let mut data = vec![4u8];
    let payload: Vec<u8> = (1u8..=32u8).collect();
    data.extend_from_slice(&payload);

    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data,
        },
        &[],
    );
    assert_eq!(res.program_result, Ok(()));
    assert_eq!(res.return_data.len(), 48);
    assert_eq!(read_u64_le(&res.return_data, 0), 0, "memcmp equal");
    assert_ne!(read_u64_le(&res.return_data, 8), 0, "is_zero32 nonzero");
    assert_eq!(read_u64_le(&res.return_data, 16), 0, "is_zero32 after zero");
    assert_ne!(read_u64_le(&res.return_data, 24), 0, "memcmp unequal");
    // [0x55; 8], wrote "ABCD" at 0..4, memmoved 0..4 -> 2..6 => "ABABCD\x55\x55"
    assert_eq!(&res.return_data[32..40], b"ABABCD\x55\x55");
    assert_eq!(&res.return_data[40..48], &payload[0..8]);
}

#[test]
fn stdlib_math_checked_and_mul_div() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let svm = setup(elf);

    let run = |op: u8, a: u64, b: u64, c: u64| {
        let mut data = vec![5u8, op];
        data.extend_from_slice(&a.to_le_bytes());
        data.extend_from_slice(&b.to_le_bytes());
        data.extend_from_slice(&c.to_le_bytes());
        run(
            &svm,
            &Instruction {
                program_id: PROGRAM_ID,
                accounts: vec![],
                data,
            },
            &[],
        )
    };
    let ok_u64 = |op: u8, a: u64, b: u64, c: u64| -> u64 {
        let res = run(op, a, b, c);
        assert_eq!(res.program_result, Ok(()), "op {op} ({a}, {b}, {c})");
        read_u64_le(&res.return_data, 0)
    };
    let fail = |op: u8, a: u64, b: u64, c: u64| {
        let res = run(op, a, b, c);
        assert_eq!(
            res.program_result,
            Err(ProgramError::ArithmeticOverflow),
            "expected overflow for op {op} ({a}, {b}, {c})"
        );
    };

    // 0: CHECKED_ADD
    assert_eq!(ok_u64(0, 100, 250, 0), 350);
    assert_eq!(ok_u64(0, u64::MAX, 0, 0), u64::MAX);
    fail(0, u64::MAX, 1, 0);

    // 1: CHECKED_SUB
    assert_eq!(ok_u64(1, 250, 100, 0), 150);
    assert_eq!(ok_u64(1, 5, 5, 0), 0);
    fail(1, 5, 6, 0);

    // 2: CHECKED_MUL
    assert_eq!(ok_u64(2, 1_000_000, 2_000_000, 0), 2_000_000_000_000);
    fail(2, 1u64 << 40, 1u64 << 40, 0);

    // 3: CHECKED_DIV, 4: CHECKED_REM
    assert_eq!(ok_u64(3, 100, 7, 0), 14);
    fail(3, 100, 0, 0);
    assert_eq!(ok_u64(4, 100, 7, 0), 2);
    fail(4, 100, 0, 0);

    // 5: MIN, 6: MAX
    assert_eq!(ok_u64(5, 9, 4, 0), 4);
    assert_eq!(ok_u64(5, 4, 9, 0), 4);
    assert_eq!(ok_u64(6, 9, 4, 0), 9);
    assert_eq!(ok_u64(6, 4, 9, 0), 9);

    // 7: CEIL_DIV (including u64::MAX without overflow!)
    assert_eq!(ok_u64(7, 0, 5, 0), 0);
    assert_eq!(ok_u64(7, 9, 3, 0), 3);
    assert_eq!(ok_u64(7, 10, 3, 0), 4);
    assert_eq!(ok_u64(7, u64::MAX, 2, 0), 1u64 << 63);
    fail(7, 10, 0, 0);

    // 8: WIDENING_MUL
    let res = run(8, u64::MAX, u64::MAX, 0);
    assert_eq!(res.program_result, Ok(()));
    let expected_prod = (u64::MAX as u128) * (u64::MAX as u128);
    assert_eq!(read_u64_le(&res.return_data, 0), expected_prod as u64);
    assert_eq!(
        read_u64_le(&res.return_data, 8),
        (expected_prod >> 64) as u64
    );

    // 9: MUL_DIV (32-bit fast path + hi==0 fast path + radix-2^32 fast path + 128-bit fallback)
    assert_eq!(ok_u64(9, 1_000, 333, 10_000), 33);
    let cases = [
        // Radix-2^32 fast path: a*b >= 2^64, denom < 2^32 (bps / token decimals)
        (100_000_000_000_000, 1_000_000_000, 10_000),
        (u64::MAX, 9_999, 10_000),
        (u64::MAX - 1, 999_999_999, 1_000_000_000),
        // hi == 0 with inputs > 2^32
        (1u64 << 33, 1_000_000, 7),
        // General 128/64 fallback: denom >= 2^32, including high-bit denom > 2^63
        (u64::MAX, u64::MAX - 1, u64::MAX),
        (u64::MAX - 7, 1_000_000_000_000, 1_000_000_000_001),
        (1u64 << 63, (1u64 << 63) + 12345, (1u64 << 63) + 1),
        (
            0xffff_ffff_ffff_fffe,
            0x8000_0000_0000_0001,
            0x8000_0000_0000_0003,
        ),
    ];
    for (a, b, d) in cases {
        let want = ((a as u128 * b as u128) / d as u128) as u64;
        assert_eq!(ok_u64(9, a, b, d), want, "mul_div({a}, {b}, {d})");
        let want_ceil = ((a as u128 * b as u128).div_ceil(d as u128)) as u64;
        assert_eq!(
            ok_u64(10, a, b, d),
            want_ceil,
            "mul_div_ceil({a}, {b}, {d})"
        );
    }
    // Exact division in MUL_DIV_CEIL doesn't round up
    assert_eq!(ok_u64(10, 100, 200, 50), 400);
    assert_eq!(ok_u64(10, 100, 201, 50), 402);
    assert_eq!(ok_u64(10, 100, 201, 51), 395);
    // Exact division in MUL_DIV_CEIL on wide path (must NOT round up or overflow)
    assert_eq!(ok_u64(10, 0, 123, 7), 0);
    assert_eq!(ok_u64(10, u64::MAX, 0, 1u64 << 40), 0);
    assert_eq!(ok_u64(10, u64::MAX, 1, 1), u64::MAX);
    assert_eq!(ok_u64(10, u64::MAX, 1, 2), 1u64 << 63);
    assert_eq!(
        ok_u64(10, u64::MAX, 0x8000_0000_0000_0001, 0x8000_0000_0000_0001),
        u64::MAX
    );
    assert_eq!(
        ok_u64(10, u64::MAX, 1_000_000_000_000, 1_000_000_000_000),
        u64::MAX
    );
    assert_eq!(ok_u64(10, 1u64 << 47, 1u64 << 48, 1u64 << 32), 1u64 << 63);

    // Knuth Algorithm D / divlu_norm corner cases:
    // - q1 starts at 2^32 + 1 (2 decrements, rhat >= 2^32)
    // - s = 0..=31 across every leading-zero count in top 32 bits
    // - floor == u64::MAX with rem > 0 (succeeds for floor, overflows for ceil)
    let corner_cases = [
        (u64::MAX, 0x8000_0000_ffff_ffff, 0x8000_0000_ffff_ffff),
        (u64::MAX, 0x8000_0000_ffff_fffe, 0x8000_0000_ffff_ffff),
        (u64::MAX, 0x8000_0000_ffff_fffd, 0x8000_0000_ffff_ffff),
        (u64::MAX, 0x8000_0001_0000_0000, 0x8000_0001_0000_0001),
        (u64::MAX, 0x8000_0000_8000_0000, 0x8000_0000_ffff_ffff),
        (
            0xffff_ffff_ffff_fffe,
            0x4000_0000_ffff_fffe,
            0x4000_0000_ffff_ffff,
        ),
        (
            0xffff_ffff_ffff_fffe,
            0x0000_0001_ffff_fffe,
            0x0000_0001_ffff_ffff,
        ),
        (u64::MAX, 1u64 << 32, (1u64 << 32) + 1),
        (u64::MAX, (1u64 << 32) - 1, 1u64 << 32),
        (0x0000_ffff_ffff_0000, 0x0000_ffff_ffff_0000, 0x1_0000_0000),
        // Digit 2: q0 starts at 2^32 + 1 and corrections reach rhat >= 2^32
        (1u64 << 32, 0x8000_0000_ffff_fffe, 0x8000_0000_ffff_ffff),
        // Worst-case wide path: 4 clz steps + 2 corrections in both digits
        (0xc7d3_2fbc_ec49_6f67, 0x0105_dd9a_61df, 0x0105_dd9a_61e5),
    ];
    for (a, b, d) in corner_cases {
        let want = ((a as u128 * b as u128) / d as u128) as u64;
        assert_eq!(
            ok_u64(9, a, b, d),
            want,
            "corner mul_div({a:#x}, {b:#x}, {d:#x})"
        );
        let want_ceil = ((a as u128 * b as u128).div_ceil(d as u128)) as u64;
        assert_eq!(
            ok_u64(10, a, b, d),
            want_ceil,
            "corner mul_div_ceil({a:#x}, {b:#x}, {d:#x})"
        );
    }

    // Sweep every leading-zero shift s in 0..=31 for denom >= 2^32
    for s in 0u32..32 {
        let d = (1u64 << (63 - s)) | 0x0000_0000_dead_beefu64.wrapping_shr(s.min(16)) | 1;
        let a = u64::MAX - (s as u64) * 17;
        let b = d.saturating_sub(1);
        let prod = a as u128 * b as u128;
        assert_eq!(ok_u64(9, a, b, d), (prod / d as u128) as u64, "shift s={s}");
        assert_eq!(
            ok_u64(10, a, b, d),
            prod.div_ceil(d as u128) as u64,
            "shift ceil s={s}"
        );
    }

    // Deterministic xorshift64* stress sweep across wide 128/64 cases
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut next_u64 = || {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        rng.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    for i in 0..120 {
        let shift = (i % 32) as u32;
        let d = ((next_u64() | (1u64 << 63)) >> shift).max(1u64 << 32);
        let a = next_u64() | (1u64 << 32);
        let b = next_u64() % d;
        let prod = a as u128 * b as u128;
        let want = (prod / d as u128) as u64;
        assert_eq!(
            ok_u64(9, a, b, d),
            want,
            "rng#{i} mul_div({a:#x}, {b:#x}, {d:#x})"
        );
        let want_ceil = prod.div_ceil(d as u128);
        if want_ceil <= u64::MAX as u128 {
            assert_eq!(
                ok_u64(10, a, b, d),
                want_ceil as u64,
                "rng#{i} mul_div_ceil({a:#x}, {b:#x}, {d:#x})"
            );
        }
    }

    // floor == u64::MAX with rem > 0: floor succeeds, ceil overflows!
    assert_eq!(
        ok_u64(9, (1u64 << 63) + 1, u64::MAX - 1, 1u64 << 63),
        u64::MAX
    );
    fail(10, (1u64 << 63) + 1, u64::MAX - 1, 1u64 << 63);

    // Overflow & div-by-zero
    fail(9, u64::MAX, u64::MAX, 1);
    fail(9, 10, 20, 0);
    fail(10, u64::MAX, u64::MAX, u64::MAX - 1);
    fail(10, 10, 20, 0);
    fail(10, 1u64 << 48, 1u64 << 48, 1u64 << 32);

    // Verify CU budgets across all four paths of MUL_DIV / MUL_DIV_CEIL plus
    // WIDENING_MUL (totals include ~137 CU fixture dispatch + return_data overhead).
    for (label, op, a, b, d, max_cu) in [
        ("wmul", 8u8, u64::MAX, u64::MAX, 0u64, 165u64),
        ("mul_div p1 (32-bit)", 9, 1_000, 333, 10_000, 155),
        ("mul_div p2 (hi==0)", 9, 1u64 << 33, 1_000_000, 7, 175),
        ("mul_div p3 (d<2^32)", 9, u64::MAX, 9_999, 10_000, 190),
        (
            "mul_div p4 (s=0)",
            9,
            0xffff_ffff_ffff_fffe,
            0x8000_0000_0000_0001,
            0x8000_0000_0000_0003,
            210,
        ),
        (
            "mul_div p4 (s=24)",
            9,
            u64::MAX - 7,
            1_000_000_000_000,
            1_000_000_000_001,
            230,
        ),
        (
            "mul_div p4 (worst)",
            9,
            0xc7d3_2fbc_ec49_6f67,
            0x0105_dd9a_61df,
            0x0105_dd9a_61e5,
            280,
        ),
        ("mul_div_ceil p1 (32-bit)", 10, 1_000, 333, 10_000, 155),
        ("mul_div_ceil p2 (hi==0)", 10, 1u64 << 33, 1_000_000, 7, 178),
        ("mul_div_ceil p3 (d<2^32)", 10, u64::MAX, 9_999, 10_000, 192),
        (
            "mul_div_ceil p4 (s=0)",
            10,
            0xffff_ffff_ffff_fffe,
            0x8000_0000_0000_0001,
            0x8000_0000_0000_0003,
            215,
        ),
        (
            "mul_div_ceil p4 (worst)",
            10,
            0xc7d3_2fbc_ec49_6f67,
            0x0105_dd9a_61df,
            0x0105_dd9a_61e5,
            285,
        ),
    ] {
        let res = run(op, a, b, d);
        assert_eq!(res.program_result, Ok(()), "{label}");
        assert!(
            res.compute_units_consumed <= max_cu,
            "{label} ({a:#x}, {b:#x}, {d:#x}) consumed {} CU, expected <= {max_cu}",
            res.compute_units_consumed
        );
    }

    // 11: STD_CHECKED_ADD r6, r6 (same-register aliasing)
    assert_eq!(ok_u64(11, 0, 0, 0), 0);
    assert_eq!(ok_u64(11, 12345, 0, 0), 24690);
    assert_eq!(ok_u64(11, (1u64 << 63) - 1, 0, 0), u64::MAX - 1);
    fail(11, 1u64 << 63, 0, 0);
    fail(11, u64::MAX, 0, 0);

    // 12: STD_CHECKED_MUL r6, r6 (same-register squaring)
    assert_eq!(ok_u64(12, 0, 0, 0), 0);
    assert_eq!(ok_u64(12, 1, 0, 0), 1);
    assert_eq!(ok_u64(12, 5, 0, 0), 25);
    assert_eq!(
        ok_u64(12, (1u64 << 32) - 1, 0, 0),
        ((1u64 << 32) - 1) * ((1u64 << 32) - 1)
    );
    fail(12, 1u64 << 32, 0, 0);
    fail(12, u64::MAX, 0, 0);
}

#[test]
fn stdlib_sysvars_and_rent_min_balance() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let mut svm = setup(elf);
    let mut clock = svm.get_sysvar::<Clock>();
    clock.slot = 123_456;
    clock.unix_timestamp = 1_700_000_000;
    svm.set_sysvar(&clock);
    svm.set_sysvar(&LastRestartSlot {
        last_restart_slot: 99_999,
    });
    let mut rent = svm.get_sysvar::<Rent>();

    // Include a threshold with nonzero low mantissa limb (0x3ff8_ffff_ffff_ffff),
    // a small threshold hitting right-shift >= 64 (1/4096), and space = 1_000_000
    // (base > 2^32) so every partial product and folded carry in the 128-bit rent
    // multiply is nonzero and observable in the output.
    for threshold in [
        1.0_f64,
        2.0_f64,
        1.5_f64,
        2.25_f64,
        f64::from_bits(0x3ff8_ffff_ffff_ffff),
        1.0_f64 / 4096.0,
    ] {
        #[allow(deprecated)]
        {
            rent.exemption_threshold = threshold.to_le_bytes();
            svm.set_sysvar(&rent);
        }
        for space in [0u64, 41, 165, 10_000, 1_000_000] {
            let mut data = vec![6u8];
            data.extend_from_slice(&space.to_le_bytes());
            let res = run(
                &svm,
                &Instruction {
                    program_id: PROGRAM_ID,
                    accounts: vec![],
                    data,
                },
                &[],
            );
            assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);
            assert_eq!(read_u64_le(&res.return_data, 0), 123_456);
            assert_eq!(read_u64_le(&res.return_data, 8), 1_700_000_000);
            assert_eq!(
                read_u64_le(&res.return_data, 16),
                rent.minimum_balance(space as usize),
                "rent mismatch for threshold={threshold}, space={space}"
            );
            assert_eq!(read_u64_le(&res.return_data, 24), rent.lamports_per_byte);
            assert_eq!(
                read_u64_le(&res.return_data, 32),
                svm.get_sysvar::<EpochSchedule>().slots_per_epoch
            );
            assert_eq!(read_u64_le(&res.return_data, 40), 99_999);
        }
    }

    // Overflowing rent threshold (2^64) must fail with ArithmeticOverflow.
    #[allow(deprecated)]
    {
        rent.exemption_threshold = 2.0_f64.powi(64).to_le_bytes();
        svm.set_sysvar(&rent);
    }
    let mut data = vec![6u8];
    data.extend_from_slice(&0u64.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data,
        },
        &[],
    );
    assert_eq!(res.program_result, Err(ProgramError::ArithmeticOverflow));

    // Zero lamports_per_byte with a huge finite threshold (2^116) must return 0, not overflow.
    rent.lamports_per_byte = 0;
    #[allow(deprecated)]
    {
        rent.exemption_threshold = 2.0_f64.powi(116).to_le_bytes();
        svm.set_sysvar(&rent);
    }
    let mut data = vec![6u8];
    data.extend_from_slice(&0u64.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data,
        },
        &[],
    );
    assert_eq!(res.program_result, Ok(()));
    assert_eq!(read_u64_le(&res.return_data, 16), 0);

    // Zero lamports_per_byte with an invalid threshold (NaN) must still fail.
    #[allow(deprecated)]
    {
        rent.exemption_threshold = f64::NAN.to_le_bytes();
        svm.set_sysvar(&rent);
    }
    let mut data = vec![6u8];
    data.extend_from_slice(&0u64.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data,
        },
        &[],
    );
    assert_eq!(res.program_result, Err(ProgramError::ArithmeticOverflow));

    // base = (128 + space) * 2^32 = 2^63: succeeds with 2^63 at threshold 1.0 and
    // hits the 2.0 fast-path overflow guard at threshold 2.0.
    rent.lamports_per_byte = 1u64 << 32;
    let space = (1u64 << 31) - 128;
    #[allow(deprecated)]
    {
        rent.exemption_threshold = 1.0_f64.to_le_bytes();
        svm.set_sysvar(&rent);
    }
    let mut data = vec![6u8];
    data.extend_from_slice(&space.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data,
        },
        &[],
    );
    assert_eq!(res.program_result, Ok(()));
    assert_eq!(read_u64_le(&res.return_data, 16), 1u64 << 63);

    #[allow(deprecated)]
    {
        rent.exemption_threshold = 2.0_f64.to_le_bytes();
        svm.set_sysvar(&rent);
    }
    let mut data = vec![6u8];
    data.extend_from_slice(&space.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data,
        },
        &[],
    );
    assert_eq!(res.program_result, Err(ProgramError::ArithmeticOverflow));

    // space + 128 overflow must fail cleanly.
    let mut data = vec![6u8];
    data.extend_from_slice(&u64::MAX.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data,
        },
        &[],
    );
    assert_eq!(res.program_result, Err(ProgramError::ArithmeticOverflow));
}

#[test]
fn stdlib_account_mutations() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let svm = setup(elf);

    let a_key = Pubkey::new_from_array([20u8; 32]);
    let b_key = Pubkey::new_from_array([21u8; 32]);
    let acct_a = Account {
        lamports: 5_000_000,
        data: vec![0xaa; 32],
        owner: PROGRAM_ID,
        ..Account::default()
    };
    let acct_b = wallet(1_000_000);

    // Direct lamport transfer
    let mut data = vec![7u8];
    data.extend_from_slice(&500_000u64.to_le_bytes());
    data.push(0);
    let ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(a_key, false),
            AccountMeta::new(b_key, false),
        ],
        data,
    };
    let res = run(
        &svm,
        &ix,
        &[(a_key, acct_a.clone()), (b_key, acct_b.clone())],
    );
    assert_eq!(res.program_result, Ok(()));
    assert_eq!(res.get_account(&a_key).unwrap().lamports, 4_500_000);
    assert_eq!(res.get_account(&b_key).unwrap().lamports, 1_500_000);

    // Self-transfer aliasing is a safe no-op (no lamport inflation)
    let mut data = vec![7u8];
    data.extend_from_slice(&500_000u64.to_le_bytes());
    data.push(1);
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(a_key, false),
                AccountMeta::new(b_key, false),
            ],
            data,
        },
        &[(a_key, acct_a.clone()), (b_key, acct_b.clone())],
    );
    assert_eq!(res.program_result, Ok(()));
    assert_eq!(res.get_account(&a_key).unwrap().lamports, 5_000_000);

    // Insufficient funds fails
    let mut data = vec![7u8];
    data.extend_from_slice(&9_000_000u64.to_le_bytes());
    data.push(0);
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(a_key, false),
                AccountMeta::new(b_key, false),
            ],
            data,
        },
        &[(a_key, acct_a.clone()), (b_key, acct_b.clone())],
    );
    assert_eq!(res.program_result, Err(ProgramError::InsufficientFunds));

    // Safe close: drains lamports, zeroes data, clears len, reassigns owner to System
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(a_key, false),
                AccountMeta::new(b_key, false),
            ],
            data: vec![8, 0],
        },
        &[(a_key, acct_a.clone()), (b_key, acct_b.clone())],
    );
    assert_eq!(res.program_result, Ok(()));
    let closed = res.get_account(&a_key).unwrap();
    assert_eq!(closed.lamports, 0);
    assert_eq!(closed.data.len(), 0);
    assert_eq!(closed.owner, system_program::ID);
    assert_eq!(res.get_account(&b_key).unwrap().lamports, 6_000_000);

    // Self-close rejected
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(a_key, false),
                AccountMeta::new(b_key, false),
            ],
            data: vec![8, 1],
        },
        &[(a_key, acct_a.clone()), (b_key, acct_b)],
    );
    assert_eq!(res.program_result, Err(ProgramError::InvalidArgument));

    // Realloc grow with zero-init & shrink & exceed MAX_GROWTH
    let mut data = vec![9u8, 1];
    data.extend_from_slice(&64u64.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(a_key, false)],
            data,
        },
        &[(a_key, acct_a.clone())],
    );
    assert_eq!(res.program_result, Ok(()));
    let grown = res.get_account(&a_key).unwrap();
    assert_eq!(grown.data.len(), 64);
    assert_eq!(&grown.data[..32], &[0xaa; 32]);
    assert_eq!(&grown.data[32..], &[0u8; 32]);

    // Shrink via STD_ACCT_REALLOC
    let mut data = vec![9u8, 0];
    data.extend_from_slice(&16u64.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(a_key, false)],
            data,
        },
        &[(a_key, acct_a.clone())],
    );
    assert_eq!(res.program_result, Ok(()));
    assert_eq!(res.get_account(&a_key).unwrap().data.len(), 16);

    // Shrink via STD_ACCT_REALLOC with immediate new_len = 16
    let mut data = vec![9u8, 2];
    data.extend_from_slice(&0u64.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(a_key, false)],
            data,
        },
        &[(a_key, acct_a.clone())],
    );
    assert_eq!(res.program_result, Ok(()));
    assert_eq!(res.get_account(&a_key).unwrap().data.len(), 16);

    // Exceeding MAX_GROWTH (10240) fails
    let mut data = vec![9u8, 0];
    data.extend_from_slice(&20_000u64.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(a_key, false)],
            data,
        },
        &[(a_key, acct_a)],
    );
    assert_eq!(res.program_result, Err(ProgramError::InvalidRealloc));
}

#[test]
fn stdlib_cpi_sys_signed_alloc_assign_and_signers() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let svm = setup(elf);

    let (pda, bump) = Pubkey::find_program_address(&[b"pda"], &PROGRAM_ID);
    let dest = Pubkey::new_from_array([30u8; 32]);

    // 10: STD_SYS_TRANSFER_SIGNED (PDA transfers 400_000 lamports out to dest)
    let mut data = vec![10u8, bump];
    data.extend_from_slice(&400_000u64.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(pda, false),
                AccountMeta::new(dest, false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            data,
        },
        &[(pda, wallet(2_000_000)), (dest, wallet(0))],
    );
    assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);
    assert_eq!(res.get_account(&pda).unwrap().lamports, 1_600_000);
    assert_eq!(res.get_account(&dest).unwrap().lamports, 400_000);

    // 11: STD_SYS_ALLOCATE + STD_SYS_ASSIGN on a pre-funded PDA
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(pda, false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            data: vec![11u8, bump],
        },
        &[(pda, wallet(10_000_000))],
    );
    assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);
    let claimed = res.get_account(&pda).unwrap();
    assert_eq!(claimed.owner, PROGRAM_ID);
    assert_eq!(claimed.data.len(), 41);
    assert_eq!(claimed.lamports, 10_000_000);

    // 12: STD_CPI_SIGNERS_BEGIN / PUSH / PTR with CreateAccount
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(OWNER, true),
                AccountMeta::new(pda, false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            data: vec![12u8, bump],
        },
        &[(OWNER, wallet(10_000_000)), (pda, wallet(0))],
    );
    assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);
    let created = res.get_account(&pda).unwrap();
    assert_eq!(created.owner, PROGRAM_ID);
    assert_eq!(created.data.len(), 32);
    assert_eq!(created.lamports, 2_000_000);

    // 17a: STD_SYS_CREATE_ACCOUNT_ALLOW_PREFUND on a 1-lamport prefunded PDA
    let mut data = vec![17u8, 1, bump];
    data.extend_from_slice(&1_999_999u64.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(OWNER, true),
                AccountMeta::new(pda, false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            data,
        },
        &[(OWNER, wallet(10_000_000)), (pda, wallet(1))],
    );
    assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);
    let prefunded = res.get_account(&pda).unwrap();
    assert_eq!(prefunded.owner, PROGRAM_ID);
    assert_eq!(prefunded.data.len(), 48);
    assert_eq!(prefunded.lamports, 2_000_000);

    // 17b: STD_SYS_CREATE_ACCOUNT_ALLOW_PREFUND unsigned (0, 0) with tx-signed new account
    let fresh = Pubkey::new_from_array([31u8; 32]);
    let mut data = vec![17u8, 0, 0];
    data.extend_from_slice(&2_000_000u64.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(OWNER, true),
                AccountMeta::new(fresh, true),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            data,
        },
        &[(OWNER, wallet(10_000_000)), (fresh, wallet(5))],
    );
    assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);
    let created_unsigned = res.get_account(&fresh).unwrap();
    assert_eq!(created_unsigned.owner, PROGRAM_ID);
    assert_eq!(created_unsigned.data.len(), 48);
    assert_eq!(created_unsigned.lamports, 2_000_005);
}

#[test]
fn stdlib_spl_cpis_and_return_data() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let Some(echo_elf) = build_echo_fixture() else {
        return;
    };
    let mut svm = setup(elf);
    svm.add_program(ECHO_PROGRAM_ID, echo_elf).unwrap();

    let keys: Vec<Pubkey> = (40u8..46u8)
        .map(|b| Pubkey::new_from_array([b; 32]))
        .collect();
    // Helper: invoke ix_spl_cpi(sub_op) and verify returning program id + echo payload
    let check_spl = |sub_op: u8, want_n: u8, want_flags: &[(u8, u8)], want_ix_data: &[u8]| {
        let mut metas = vec![
            AccountMeta::new(keys[0], true),
            AccountMeta::new(keys[1], true),
            AccountMeta::new(keys[2], true),
            AccountMeta::new(keys[3], true),
        ];
        let mut accts = vec![
            (keys[0], wallet(1_000)),
            (keys[1], wallet(1_000)),
            (keys[2], wallet(1_000)),
            (keys[3], wallet(1_000)),
        ];
        if sub_op == 5 || sub_op == 6 {
            metas.push(AccountMeta::new_readonly(keys[4], false));
            metas.push(AccountMeta::new_readonly(keys[5], false));
            accts.push((keys[4], wallet(1_000)));
            accts.push((keys[5], wallet(1_000)));
        }
        metas.push(AccountMeta::new_readonly(ECHO_PROGRAM_ID, false));

        let res = run(
            &svm,
            &Instruction {
                program_id: PROGRAM_ID,
                accounts: metas,
                data: vec![13, sub_op],
            },
            &accts,
        );
        assert_eq!(
            res.program_result,
            Ok(()),
            "sub_op {sub_op}: {:?}",
            res.logs
        );
        // First 32 bytes: returning program id captured by STD_GET_RETURN_DATA
        assert_eq!(&res.return_data[..32], ECHO_PROGRAM_ID.as_ref());
        let echo = &res.return_data[32..];
        assert_eq!(echo[0], want_n, "account count for sub_op {sub_op}");
        for (i, &(w, s)) in want_flags.iter().enumerate() {
            assert_eq!(
                (echo[1 + 2 * i], echo[2 + 2 * i]),
                (w, s),
                "flags for sub_op {sub_op} acct {i}"
            );
        }
        let ix_start = 1 + 2 * (want_n as usize);
        assert_eq!(
            &echo[ix_start..],
            want_ix_data,
            "ix data for sub_op {sub_op}"
        );
    };

    // 0: STD_SPL_TRANSFER (amount = 777)
    let mut d = vec![3u8];
    d.extend_from_slice(&777u64.to_le_bytes());
    check_spl(0, 3, &[(1, 0), (1, 0), (0, 1)], &d);

    // 1: STD_SPL_TRANSFER_CHECKED (amount = 888, decimals = 6)
    let mut d = vec![12u8];
    d.extend_from_slice(&888u64.to_le_bytes());
    d.push(6);
    check_spl(1, 4, &[(1, 0), (0, 0), (1, 0), (0, 1)], &d);

    // 2: STD_SPL_MINT_TO (amount = 999)
    let mut d = vec![7u8];
    d.extend_from_slice(&999u64.to_le_bytes());
    check_spl(2, 3, &[(1, 0), (1, 0), (0, 1)], &d);

    // 3: STD_SPL_BURN (amount = 111)
    let mut d = vec![8u8];
    d.extend_from_slice(&111u64.to_le_bytes());
    check_spl(3, 3, &[(1, 0), (1, 0), (0, 1)], &d);

    // 4: STD_SPL_CLOSE_ACCOUNT
    check_spl(4, 3, &[(1, 0), (1, 0), (0, 1)], &[9]);

    // 5: STD_ATA_CREATE
    check_spl(
        5,
        6,
        &[(1, 1), (1, 0), (0, 0), (0, 0), (0, 0), (0, 0)],
        &[0],
    );

    // 6: STD_ATA_CREATE_IDEMPOTENT
    check_spl(
        6,
        6,
        &[(1, 1), (1, 0), (0, 0), (0, 0), (0, 0), (0, 0)],
        &[1],
    );

    // 7: STD_SPL_APPROVE (amount = 222)
    let mut d = vec![4u8];
    d.extend_from_slice(&222u64.to_le_bytes());
    check_spl(7, 3, &[(1, 0), (0, 0), (0, 1)], &d);

    // 8: STD_SPL_REVOKE
    check_spl(8, 2, &[(1, 0), (0, 1)], &[5]);

    // 9: STD_SPL_SET_AUTHORITY (CloseAccount=3, Some(keys[2]))
    let mut d = vec![6u8, 3, 1];
    d.extend_from_slice(keys[2].as_ref());
    check_spl(9, 2, &[(1, 0), (0, 1)], &d);

    // 10: STD_SPL_CLEAR_AUTHORITY (CloseAccount=3, None)
    check_spl(10, 2, &[(1, 0), (0, 1)], &[6, 3, 0]);

    // 11: STD_SPL_MINT_TO_CHECKED (amount = 333, decimals = 9 in r0)
    let mut d = vec![14u8];
    d.extend_from_slice(&333u64.to_le_bytes());
    d.push(9);
    check_spl(11, 3, &[(1, 0), (1, 0), (0, 1)], &d);

    // 12: STD_SPL_SYNC_NATIVE
    check_spl(12, 1, &[(1, 0)], &[17]);

    // 13: STD_SPL_INITIALIZE_ACCOUNT3 (owner = keys[2])
    let mut d = vec![18u8];
    d.extend_from_slice(keys[2].as_ref());
    check_spl(13, 2, &[(1, 0), (0, 0)], &d);
}

#[test]
fn stdlib_log_all_syscalls() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let svm = setup(elf);

    let key = Pubkey::new_from_array([50u8; 32]);
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new_readonly(key, false)],
            data: vec![14],
        },
        &[(key, wallet(1))],
    );
    assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);
}

#[test]
fn stdlib_hash_and_merkle_verify() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let svm = setup(elf);

    // Hash "abc" with SHA-256, Keccak-256, and Blake3
    let mut data = vec![15u8];
    data.extend_from_slice(b"abc");
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data,
        },
        &[],
    );
    assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);
    assert_eq!(res.return_data.len(), 96);
    assert_eq!(
        &res.return_data[0..32],
        &hex_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")[..]
    );
    assert_eq!(
        &res.return_data[32..64],
        &hex_bytes("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")[..]
    );
    assert_eq!(
        &res.return_data[64..96],
        &hex_bytes("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")[..]
    );

    // 4-leaf sorted-pair SHA-256 Merkle tree vectors
    let leaf0: [u8; 32] = [
        210, 219, 240, 6, 249, 109, 208, 80, 68, 168, 246, 61, 143, 17, 143, 35, 146, 91, 164, 204,
        87, 80, 248, 182, 200, 226, 135, 253, 80, 108, 129, 136,
    ];
    let leaf1: [u8; 32] = [
        65, 64, 191, 14, 133, 105, 237, 3, 236, 131, 136, 113, 255, 47, 25, 14, 155, 62, 168, 107,
        192, 131, 215, 233, 144, 16, 73, 247, 95, 0, 232, 85,
    ];
    let leaf2: [u8; 32] = [
        100, 152, 55, 221, 203, 126, 25, 103, 8, 109, 125, 53, 170, 239, 123, 151, 92, 81, 56, 21,
        217, 111, 198, 231, 0, 21, 233, 58, 43, 254, 15, 154,
    ];
    let leaf3: [u8; 32] = [
        159, 222, 86, 195, 118, 118, 11, 211, 153, 184, 46, 184, 86, 146, 41, 162, 223, 241, 146,
        25, 65, 26, 199, 17, 84, 223, 234, 178, 207, 80, 36, 84,
    ];
    let n01: [u8; 32] = [
        112, 238, 195, 62, 193, 229, 94, 220, 246, 21, 10, 45, 144, 252, 143, 62, 132, 65, 235,
        190, 203, 207, 154, 251, 132, 252, 183, 168, 181, 18, 167, 46,
    ];
    let n23: [u8; 32] = [
        225, 76, 163, 182, 246, 30, 89, 179, 65, 46, 36, 231, 102, 30, 227, 155, 13, 62, 243, 79,
        163, 175, 248, 73, 122, 232, 194, 137, 127, 216, 242, 213,
    ];
    let root: [u8; 32] = [
        137, 3, 130, 160, 27, 169, 155, 107, 250, 212, 111, 170, 188, 141, 80, 225, 49, 24, 66,
        166, 40, 245, 223, 85, 237, 134, 232, 149, 234, 134, 114, 197,
    ];

    let verify = |r: &[u8; 32], leaf: &[u8; 32], proof: &[[u8; 32]]| {
        let mut data = vec![16u8];
        data.extend_from_slice(r);
        data.extend_from_slice(leaf);
        data.push(proof.len() as u8);
        for p in proof {
            data.extend_from_slice(p);
        }
        run(
            &svm,
            &Instruction {
                program_id: PROGRAM_ID,
                accounts: vec![],
                data,
            },
            &[],
        )
    };

    // Valid proofs for all 4 leaves (exercises both cur < sib and cur > sib branches!)
    assert_eq!(verify(&root, &leaf0, &[leaf1, n23]).program_result, Ok(()));
    assert_eq!(verify(&root, &leaf1, &[leaf0, n23]).program_result, Ok(()));
    assert_eq!(verify(&root, &leaf2, &[leaf3, n01]).program_result, Ok(()));
    assert_eq!(verify(&root, &leaf3, &[leaf2, n01]).program_result, Ok(()));

    // Depth-0 proof (leaf == root)
    assert_eq!(verify(&leaf0, &leaf0, &[]).program_result, Ok(()));

    // Tampered leaf fails
    let mut bad_leaf = leaf0;
    bad_leaf[0] ^= 1;
    assert_eq!(
        verify(&root, &bad_leaf, &[leaf1, n23]).program_result,
        Err(ProgramError::InvalidArgument)
    );

    // Tampered proof fails
    assert_eq!(
        verify(&root, &leaf0, &[leaf2, n23]).program_result,
        Err(ProgramError::InvalidArgument)
    );

    // Tampered root fails
    let mut bad_root = root;
    bad_root[31] ^= 1;
    assert_eq!(
        verify(&bad_root, &leaf0, &[leaf1, n23]).program_result,
        Err(ProgramError::InvalidArgument)
    );
}

fn build_r2_entry_fixture() -> Option<&'static [u8]> {
    static ELF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ELF.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture = root.join("tests/litesvm");
        build_program(
            "r2-entry",
            &fixture.join("unprotected-std.toml"),
            &fixture.join("src/r2_entry/r2_entry.s"),
        )
    })
    .as_deref()
}

#[test]
fn pinocchio_v012_simd0449_entrypoint_and_macros() {
    let Some(elf) = build_r2_entry_fixture() else {
        return;
    };
    let svm = setup(elf);

    // 1. O(1) SIMD-0449 account access across 16 accounts (including a duplicate!)
    let keys: Vec<Pubkey> = (60u8..75u8)
        .map(|b| Pubkey::new_from_array([b; 32]))
        .collect();
    let mut metas: Vec<AccountMeta> = keys
        .iter()
        .map(|k| AccountMeta::new_readonly(*k, false))
        .collect();
    // Position 15 duplicates account 3 — SIMD-0449 resolves it directly to acct[3]!
    metas.push(AccountMeta::new_readonly(keys[3], false));

    let accts: Vec<(Pubkey, Account)> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            (
                *k,
                Account {
                    lamports: 1_000,
                    data: vec![i as u8; 16 + i * 3],
                    owner: system_program::ID,
                    ..Account::default()
                },
            )
        })
        .collect();

    // Direct O(1) lookup of account 14 (unique) and account 15 (duplicate of 3)
    for (idx, want_key) in [(14u8, keys[14]), (15u8, keys[3])] {
        let direct = run(
            &svm,
            &Instruction {
                program_id: PROGRAM_ID,
                accounts: metas.clone(),
                data: vec![0, idx],
            },
            &accts,
        );
        assert_eq!(
            direct.program_result,
            Ok(()),
            "direct idx {idx}: {:?}",
            direct.logs
        );
        assert_eq!(&direct.return_data[0..32], PROGRAM_ID.as_ref());
        assert_eq!(&direct.return_data[32..64], keys[0].as_ref());
        assert_eq!(&direct.return_data[64..96], want_key.as_ref());
    }

    // 2. Pinocchio v0.12 original_data_len snapshot + multi-realloc guard:
    //    start with 100 bytes; two reallocs to 5100 then 10340 (== 100 + 10240) pass;
    //    two reallocs to 6100 then 12100 (> 100 + 10240) fail on the second realloc!
    let r_key = Pubkey::new_from_array([80u8; 32]);
    let pad_keys: Vec<Pubkey> = (81u8..86u8)
        .map(|b| Pubkey::new_from_array([b; 32]))
        .collect();
    let mut r_metas = vec![AccountMeta::new(r_key, false)];
    let mut r_accts = vec![(
        r_key,
        Account {
            lamports: 100_000_000,
            data: vec![0x5a; 100],
            owner: PROGRAM_ID,
            ..Account::default()
        },
    )];
    // Include 5 extra accounts so STD_ACCT_SNAPSHOT_ALL exercises both the 4x loop and tail
    for k in &pad_keys {
        r_metas.push(AccountMeta::new_readonly(*k, false));
        r_accts.push((*k, wallet(1_000)));
    }

    let mut ok_data = vec![1u8];
    ok_data.extend_from_slice(&5_100u64.to_le_bytes());
    ok_data.extend_from_slice(&10_340u64.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: r_metas.clone(),
            data: ok_data,
        },
        &r_accts,
    );
    assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);
    let resized = res.get_account(&r_key).unwrap();
    assert_eq!(resized.data.len(), 10_340);
    assert_eq!(&resized.data[..100], &[0x5a; 100]);
    assert!(resized.data[100..].iter().all(|&b| b == 0));

    let mut bad_data = vec![1u8];
    bad_data.extend_from_slice(&6_100u64.to_le_bytes());
    bad_data.extend_from_slice(&12_100u64.to_le_bytes());
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: r_metas,
            data: bad_data,
        },
        &r_accts,
    );
    assert_eq!(
        res.program_result,
        Err(ProgramError::InvalidRealloc),
        "multi-realloc beyond orig + MAX_GROWTH must fail"
    );

    // 3. STD_IS_OWNED_BY before and after STD_ACCT_CLOSE (no stale owner reference)
    let dest = Pubkey::new_from_array([89u8; 32]);
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(r_key, false),
                AccountMeta::new(dest, false),
            ],
            data: vec![2],
        },
        &[
            (
                r_key,
                Account {
                    lamports: 1_000_000,
                    data: vec![1, 2, 3, 4],
                    owner: PROGRAM_ID,
                    ..Account::default()
                },
            ),
            (dest, wallet(500)),
        ],
    );
    assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);
    assert_eq!(res.return_data, vec![1, 0, 1, 0]);

    // 4. Instructions sysvar LE introspection (STD_REQUIRE_INSTRUCTIONS_SYSVAR + bounds-checked AT)
    let ixs_key: Pubkey = "Sysvar1nstructions1111111111111111111111111"
        .parse()
        .unwrap();
    let inspect = |index| Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![AccountMeta::new_readonly(ixs_key, false)],
        data: vec![3, index],
    };
    // Give the first instruction a different account count to detect a wrong offset.
    let mut first = inspect(0);
    first
        .accounts
        .push(AccountMeta::new_readonly(system_program::ID, false));
    let res = simulate(&svm, &[first.clone(), inspect(1)], &[]);
    assert_eq!(res.program_result, Ok(()), "{:?}", res.logs);
    assert_eq!(&res.return_data[..2], &2u16.to_le_bytes());
    assert_eq!(&res.return_data[2..4], &1u16.to_le_bytes());
    // One account, no signer/writable flags, then the first byte of the sysvar key.
    assert_eq!(&res.return_data[4..], &[1, 0, 0, ixs_key.to_bytes()[0]]);

    let res = simulate(&svm, &[first, inspect(2)], &[]);
    assert_eq!(res.program_result, Err(ProgramError::InvalidArgument));

    // Forged instructions sysvar account key rejected
    let forged_key = Pubkey::new_from_array([90u8; 32]);
    let res = run(
        &svm,
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new_readonly(forged_key, false)],
            data: vec![3, 0],
        },
        &[(forged_key, wallet(1))],
    );
    assert_eq!(res.program_result, Err(ProgramError::IncorrectProgramId));
}

// ============================================================================
// SPL Token Escrow example (examples/escrow/escrow.s): Make, Take, Refund
// ============================================================================

fn build_escrow_example() -> Option<&'static [u8]> {
    static ELF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ELF.get_or_init(|| {
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/escrow");
        build_program(
            "escrow-example",
            &example.join("unprotected-std.toml"),
            &example.join("escrow.s"),
        )
    })
    .as_deref()
}

fn build_mock_token_fixture() -> Option<&'static [u8]> {
    static ELF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ELF.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture = root.join("tests/litesvm");
        build_program(
            "mock-token",
            &fixture.join("unprotected-std.toml"),
            &fixture.join("src/mock_token/mock_token.s"),
        )
    })
    .as_deref()
}

fn token_program_id() -> Pubkey {
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
        .parse()
        .unwrap()
}

fn spl_token_account(mint: Pubkey, owner: Pubkey, amount: u64, lamports: u64) -> Account {
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(mint.as_ref());
    data[32..64].copy_from_slice(owner.as_ref());
    data[64..72].copy_from_slice(&amount.to_le_bytes());
    data[108] = 1; // AccountState::Initialized
    Account {
        lamports,
        data,
        owner: token_program_id(),
        ..Account::default()
    }
}

fn token_amount(acct: &Account) -> u64 {
    read_u64_le(&acct.data, 64)
}

#[test]
fn escrow_example_make_take_and_refund() {
    let Some(escrow_elf) = build_escrow_example() else {
        return;
    };
    let Some(token_elf) = build_mock_token_fixture() else {
        return;
    };
    let mut svm = setup(escrow_elf);
    svm.add_program(token_program_id(), token_elf).unwrap();
    let tok_id = token_program_id();

    let maker = Pubkey::new_from_array([101u8; 32]);
    let taker = Pubkey::new_from_array([102u8; 32]);
    let mint_a = Pubkey::new_from_array([103u8; 32]);
    let mint_b = Pubkey::new_from_array([104u8; 32]);
    let maker_ata_a = Pubkey::new_from_array([105u8; 32]);
    let maker_ata_b = Pubkey::new_from_array([106u8; 32]);
    let taker_ata_a = Pubkey::new_from_array([107u8; 32]);
    let taker_ata_b = Pubkey::new_from_array([108u8; 32]);
    let vault = Pubkey::new_from_array([109u8; 32]);

    let seed: u64 = 42;
    let deposit: u64 = 500;
    let receive: u64 = 200;
    let (escrow, bump) = Pubkey::find_program_address(
        &[b"escrow", maker.as_ref(), &seed.to_le_bytes()],
        &PROGRAM_ID,
    );

    let maker_init_lamports = 10_000_000u64;
    let vault_rent = 2_039_280u64;
    let escrow_rent = svm.minimum_balance_for_rent_exemption(146);

    // --- 1. Make ---
    let mut make_data = vec![0u8];
    make_data.extend_from_slice(&seed.to_le_bytes());
    make_data.extend_from_slice(&deposit.to_le_bytes());
    make_data.extend_from_slice(&receive.to_le_bytes());

    let make_ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(maker, true),
            AccountMeta::new(escrow, false),
            AccountMeta::new_readonly(mint_a, false),
            AccountMeta::new_readonly(mint_b, false),
            AccountMeta::new(maker_ata_a, false),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(system_program::ID, false),
            AccountMeta::new_readonly(tok_id, false),
        ],
        data: make_data.clone(),
    };
    let make_accounts = vec![
        (maker, wallet(maker_init_lamports)),
        (escrow, wallet(0)),
        (mint_a, wallet(1)),
        (mint_b, wallet(1)),
        (
            maker_ata_a,
            spl_token_account(mint_a, maker, 1_000, vault_rent),
        ),
        (vault, spl_token_account(mint_a, escrow, 0, vault_rent)),
    ];

    let make_res = run(&svm, &make_ix, &make_accounts);
    assert_eq!(make_res.program_result, Ok(()), "make: {:?}", make_res.logs);
    eprintln!("escrow make: {} CU", make_res.compute_units_consumed);

    let escrow_after_make = make_res.get_account(&escrow).unwrap().clone();
    assert_eq!(escrow_after_make.owner, PROGRAM_ID);
    assert_eq!(escrow_after_make.lamports, escrow_rent);
    assert_eq!(escrow_after_make.data.len(), 146);
    assert_eq!(escrow_after_make.data[0], 1);
    assert_eq!(read_u64_le(&escrow_after_make.data, 1), seed);
    assert_eq!(&escrow_after_make.data[9..41], maker.as_ref());
    assert_eq!(&escrow_after_make.data[41..73], mint_a.as_ref());
    assert_eq!(&escrow_after_make.data[73..105], mint_b.as_ref());
    assert_eq!(&escrow_after_make.data[105..137], vault.as_ref());
    assert_eq!(read_u64_le(&escrow_after_make.data, 137), receive);
    assert_eq!(escrow_after_make.data[145], bump);

    let maker_after_make = make_res.get_account(&maker).unwrap().clone();
    assert_eq!(maker_after_make.lamports, maker_init_lamports - escrow_rent);
    let maker_ata_a_after_make = make_res.get_account(&maker_ata_a).unwrap().clone();
    assert_eq!(token_amount(&maker_ata_a_after_make), 500);
    let vault_after_make = make_res.get_account(&vault).unwrap().clone();
    assert_eq!(token_amount(&vault_after_make), deposit);

    // --- 2. Take ---
    let mut take_data = vec![1u8];
    take_data.extend_from_slice(&deposit.to_le_bytes());
    take_data.extend_from_slice(&receive.to_le_bytes());
    let take_ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(taker, true),
            AccountMeta::new(maker, false),
            AccountMeta::new(escrow, false),
            AccountMeta::new_readonly(mint_a, false),
            AccountMeta::new_readonly(mint_b, false),
            AccountMeta::new(vault, false),
            AccountMeta::new(taker_ata_a, false),
            AccountMeta::new(taker_ata_b, false),
            AccountMeta::new(maker_ata_b, false),
            AccountMeta::new_readonly(tok_id, false),
        ],
        data: take_data,
    };
    let take_accounts = vec![
        (taker, wallet(5_000_000)),
        (maker, maker_after_make.clone()),
        (escrow, escrow_after_make.clone()),
        (mint_a, wallet(1)),
        (mint_b, wallet(1)),
        (vault, vault_after_make.clone()),
        (taker_ata_a, spl_token_account(mint_a, taker, 0, vault_rent)),
        (
            taker_ata_b,
            spl_token_account(mint_b, taker, 300, vault_rent),
        ),
        (
            maker_ata_b,
            spl_token_account(mint_b, maker, 50, vault_rent),
        ),
    ];

    let take_res = run(&svm, &take_ix, &take_accounts);
    assert_eq!(take_res.program_result, Ok(()), "take: {:?}", take_res.logs);
    eprintln!("escrow take: {} CU", take_res.compute_units_consumed);

    assert_eq!(
        token_amount(take_res.get_account(&taker_ata_a).unwrap()),
        500
    );
    assert_eq!(
        token_amount(take_res.get_account(&taker_ata_b).unwrap()),
        100
    );
    assert_eq!(
        token_amount(take_res.get_account(&maker_ata_b).unwrap()),
        250
    );
    let closed_vault = take_res.get_account(&vault).unwrap();
    assert_eq!(closed_vault.lamports, 0);
    assert_eq!(closed_vault.data.len(), 0);
    assert_eq!(closed_vault.owner, system_program::ID);
    let closed_escrow = take_res.get_account(&escrow).unwrap();
    assert_eq!(closed_escrow.lamports, 0);
    assert_eq!(closed_escrow.data.len(), 0);
    assert_eq!(closed_escrow.owner, system_program::ID);
    // Maker got back both escrow_rent and vault_rent
    assert_eq!(
        take_res.get_account(&maker).unwrap().lamports,
        maker_init_lamports + vault_rent
    );

    // --- 3. Refund (from the post-Make state) ---
    let refund_ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(maker, true),
            AccountMeta::new(escrow, false),
            AccountMeta::new_readonly(mint_a, false),
            AccountMeta::new(vault, false),
            AccountMeta::new(maker_ata_a, false),
            AccountMeta::new_readonly(tok_id, false),
        ],
        data: vec![2],
    };
    let refund_accounts = vec![
        (maker, maker_after_make),
        (escrow, escrow_after_make.clone()),
        (mint_a, wallet(1)),
        (vault, vault_after_make.clone()),
        (maker_ata_a, maker_ata_a_after_make),
    ];

    let refund_res = run(&svm, &refund_ix, &refund_accounts);
    assert_eq!(
        refund_res.program_result,
        Ok(()),
        "refund: {:?}",
        refund_res.logs
    );
    eprintln!("escrow refund: {} CU", refund_res.compute_units_consumed);

    assert_eq!(
        token_amount(refund_res.get_account(&maker_ata_a).unwrap()),
        1_000
    );
    assert_eq!(refund_res.get_account(&vault).unwrap().lamports, 0);
    assert_eq!(refund_res.get_account(&escrow).unwrap().lamports, 0);
    assert_eq!(
        refund_res.get_account(&escrow).unwrap().owner,
        system_program::ID
    );
    assert_eq!(
        refund_res.get_account(&maker).unwrap().lamports,
        maker_init_lamports + vault_rent
    );

    // --- 4. Security / negative checks ---
    // Unauthorized refund by taker (not maker) rejected
    let bad_refund_ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(taker, true),
            AccountMeta::new(escrow, false),
            AccountMeta::new_readonly(mint_a, false),
            AccountMeta::new(vault, false),
            AccountMeta::new(taker_ata_a, false),
            AccountMeta::new_readonly(tok_id, false),
        ],
        data: vec![2],
    };
    let bad_refund_accts = vec![
        (taker, wallet(5_000_000)),
        (escrow, escrow_after_make.clone()),
        (mint_a, wallet(1)),
        (vault, vault_after_make),
        (taker_ata_a, spl_token_account(mint_a, taker, 0, vault_rent)),
    ];
    assert_eq!(
        run(&svm, &bad_refund_ix, &bad_refund_accts).program_result,
        Err(ProgramError::IllegalOwner)
    );

    // Re-init of existing escrow rejected
    let mut reinit_accts = make_accounts.clone();
    reinit_accts[1].1 = escrow_after_make;
    assert_eq!(
        run(&svm, &make_ix, &reinit_accts).program_result,
        Err(ProgramError::AccountAlreadyInitialized)
    );

    // Zero deposit rejected
    let mut zero_dep_ix = make_ix.clone();
    zero_dep_ix.data[9..17].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(
        run(&svm, &zero_dep_ix, &make_accounts).program_result,
        Err(ProgramError::InvalidArgument)
    );

    // Same mint_a == mint_b rejected
    let mut same_mint_ix = make_ix.clone();
    same_mint_ix.accounts[3] = AccountMeta::new_readonly(mint_a, false);
    assert_eq!(
        run(&svm, &same_mint_ix, &make_accounts).program_result,
        Err(ProgramError::InvalidArgument)
    );

    // Take with wrong maker_ata_b owner (taker tries to pay themselves) rejected
    let mut steal_take_accts = take_accounts.clone();
    steal_take_accts[8].1 = spl_token_account(mint_b, taker, 0, vault_rent);
    assert_eq!(
        run(&svm, &take_ix, &steal_take_accts).program_result,
        Err(ProgramError::IllegalOwner)
    );

    // Take with tampered escrow bump rejected by STD_PDA_CHECK
    let mut bad_bump_accts = take_accounts.clone();
    bad_bump_accts[2].1.data[145] = bump.wrapping_add(1);
    assert_eq!(
        run(&svm, &take_ix, &bad_bump_accts).program_result,
        Err(ProgramError::InvalidSeeds)
    );

    // Price protection: Take expecting different deposit or receive rejected
    // (blocks maker Refund + Make front-running with worse terms)
    let mut bad_dep_take = take_ix.clone();
    bad_dep_take.data[1..9].copy_from_slice(&501u64.to_le_bytes());
    assert_eq!(
        run(&svm, &bad_dep_take, &take_accounts).program_result,
        Err(ProgramError::InvalidArgument)
    );
    let mut bad_rcv_take = take_ix.clone();
    bad_rcv_take.data[9..17].copy_from_slice(&199u64.to_le_bytes());
    assert_eq!(
        run(&svm, &bad_rcv_take, &take_accounts).program_result,
        Err(ProgramError::InvalidArgument)
    );

    // A donation to the vault cannot block Take: `expected_deposit` is a
    // minimum, and the taker receives the whole live balance.
    let mut donated_accts = take_accounts.clone();
    donated_accts[5].1 = spl_token_account(mint_a, escrow, deposit + 1, vault_rent);
    let donated_res = run(&svm, &take_ix, &donated_accts);
    assert_eq!(
        donated_res.program_result,
        Ok(()),
        "donated take: {:?}",
        donated_res.logs
    );
    assert_eq!(
        token_amount(donated_res.get_account(&taker_ata_a).unwrap()),
        deposit + 1
    );
    assert_eq!(donated_res.get_account(&vault).unwrap().lamports, 0);

    // Paying the maker from the maker's own account (an SPL self-transfer
    // moves nothing) rejected
    let mut self_pay_ix = take_ix.clone();
    self_pay_ix.accounts[7] = AccountMeta::new(maker_ata_b, false);
    assert_eq!(
        run(&svm, &self_pay_ix, &take_accounts).program_result,
        Err(ProgramError::InvalidArgument)
    );

    // Substitute vault (same mint & owner=escrow, different pubkey) rejected
    let fake_vault = Pubkey::new_from_array([110u8; 32]);
    let mut sub_vault_ix = take_ix;
    sub_vault_ix.accounts[5] = AccountMeta::new(fake_vault, false);
    let mut sub_vault_accts = take_accounts;
    sub_vault_accts[5] = (
        fake_vault,
        spl_token_account(mint_a, escrow, deposit, vault_rent),
    );
    assert_eq!(
        run(&svm, &sub_vault_ix, &sub_vault_accts).program_result,
        Err(ProgramError::InvalidAccountData)
    );

    // Vault with close_authority, delegate, or frozen state rejected in Make
    let mut close_auth_accts = make_accounts.clone();
    close_auth_accts[5].1.data[129..133].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        run(&svm, &make_ix, &close_auth_accts).program_result,
        Err(ProgramError::InvalidAccountData)
    );
    let mut delegate_accts = make_accounts.clone();
    delegate_accts[5].1.data[72..76].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        run(&svm, &make_ix, &delegate_accts).program_result,
        Err(ProgramError::InvalidAccountData)
    );
    let mut frozen_accts = make_accounts.clone();
    frozen_accts[5].1.data[108] = 2;
    assert_eq!(
        run(&svm, &make_ix, &frozen_accts).program_result,
        Err(ProgramError::InvalidAccountData)
    );

    // 1-lamport pre-funded escrow PDA succeeds via CreateAccountAllowPrefund
    // and maker pays only the exact rent top-up (escrow_rent - 1).
    let mut prefund_accts = make_accounts;
    prefund_accts[1].1 = wallet(1);
    let prefund_res = run(&svm, &make_ix, &prefund_accts);
    assert_eq!(
        prefund_res.program_result,
        Ok(()),
        "prefunded make: {:?}",
        prefund_res.logs
    );
    assert_eq!(
        prefund_res.get_account(&escrow).unwrap().lamports,
        escrow_rent
    );
    assert_eq!(
        prefund_res.get_account(&maker).unwrap().lamports,
        maker_init_lamports - (escrow_rent - 1)
    );
}

/// Verify build-time stack/CPI overflow traps and CLI `.include` + stale-file cleanup.
#[test]
fn compile_time_guards_and_cli_behavior() {
    if Command::new("sbpf").arg("--version").output().is_err() {
        assert!(
            env::var_os("CI").is_none(),
            "sbpf must be on PATH in CI (refusing to silently skip build tests)"
        );
        return;
    }

    let run_build = |tag: &str, files: &[(&str, &str)]| -> std::process::Output {
        let dir = env::temp_dir().join(format!(
            "unprotected-std-guard-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        for (rel, body) in files {
            let p = dir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, body).unwrap();
        }
        let out = Command::new(env!("CARGO_BIN_EXE_unprotected-std"))
            .arg("build")
            .current_dir(&dir)
            .output()
            .unwrap();
        let _ = fs::remove_dir_all(&dir);
        out
    };

    // 1. STD_STACK_ALLOC past 4096 bytes must fail assembly at build time
    let out = run_build(
        "stack-overflow",
        &[(
            "src/p/p.s",
            ".use std.stack : STD_STACK_RESET, STD_STACK_ALLOC\n.globl entrypoint\nentrypoint:\n  STD_STACK_RESET\n  STD_STACK_ALLOC BIG, 3500\n  mov64 r0, 0\n  exit\n",
        )],
    );
    assert!(
        !out.status.success(),
        "expected stack overflow trap to fail build"
    );

    // 2. Pushing more accounts than STD_CPI_BEGIN n must fail assembly at build time
    let out = run_build(
        "cpi-push-overflow",
        &[(
            "src/p/p.s",
            ".use std.cpi : STD_CPI_BEGIN, STD_CPI_PUSH\n.globl entrypoint\nentrypoint:\n  STD_CPI_BEGIN 1, 8\n  STD_CPI_PUSH r6, 1, 0, r3\n  STD_CPI_PUSH r7, 1, 0, r3\n  mov64 r0, 0\n  exit\n",
        )],
    );
    assert!(
        !out.status.success(),
        "expected extra STD_CPI_PUSH to fail build"
    );

    // 3. Stale deleted programs do not keep rebuilding, and sibling files copy for .include
    let dir = env::temp_dir().join(format!("unprotected-std-cli-clean-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src/prog_a")).unwrap();
    fs::write(
        dir.join("src/prog_a/prog_a.s"),
        ".globl entrypoint\nentrypoint:\n  mov64 r0, 0\n  exit\n",
    )
    .unwrap();
    fs::write(dir.join("src/prog_a/helper.inc"), ".equ HELPER_OK, 0\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_unprotected-std"))
        .arg("build")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Sibling file was copied into the work tree
    assert!(
        dir.join(".unprotected-std")
            .join(dir.file_name().unwrap())
            .join("src/prog_a/helper.inc")
            .is_file()
    );

    // Delete prog_a and add prog_b; work tree should no longer contain prog_a
    fs::remove_dir_all(dir.join("src/prog_a")).unwrap();
    fs::create_dir_all(dir.join("src/prog_b")).unwrap();
    fs::write(
        dir.join("src/prog_b/prog_b.s"),
        ".globl entrypoint\nentrypoint:\n  mov64 r0, 0\n  exit\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_unprotected-std"))
        .arg("build")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !dir.join(".unprotected-std")
            .join(dir.file_name().unwrap())
            .join("src/prog_a")
            .exists(),
        "deleted program must be cleared from .unprotected-std work tree"
    );

    // Zero programs produces a clear error (not "install sbpf")
    fs::remove_dir_all(dir.join("src/prog_b")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_unprotected-std"))
        .arg("build")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no programs found") && !stderr.contains("cargo install sbpf"),
        "unexpected stderr: {stderr}"
    );
    let _ = fs::remove_dir_all(&dir);

    // 4. `.use` expands into `_unprotected_std_prelude.inc` keeping 1-to-1 line numbers
    let dir = env::temp_dir().join(format!(
        "unprotected-std-prelude-lines-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src/prog_p")).unwrap();
    let src = "# line 1\n.use std.input : ACCT_KEY\n.use std.assert : STD_REQUIRE_EQ, STD_REQUIRE_NE\n\n.globl entrypoint\nentrypoint:\n  mov64 r0, 1\n  STD_REQUIRE_EQ r0, 1, STD_ERR_INVALID_ARGUMENT\n  STD_REQUIRE_NE r0, 0, STD_ERR_INVALID_ARGUMENT\n  mov64 r0, 0\n  exit\n";
    fs::write(dir.join("src/prog_p/prog_p.s"), src).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_unprotected-std"))
        .arg("build")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let work_prog = dir
        .join(".unprotected-std")
        .join(dir.file_name().unwrap())
        .join("src/prog_p");
    assert!(work_prog.join("_unprotected_std_prelude.inc").is_file());
    let emitted = fs::read_to_string(work_prog.join("prog_p.s")).unwrap();
    assert_eq!(emitted.lines().count(), src.lines().count(), "{emitted}");
    assert_eq!(
        emitted.lines().nth(5),
        Some("entrypoint:"),
        "entrypoint must stay on line 6: {emitted}"
    );
    let _ = fs::remove_dir_all(&dir);

    // 5. `unprotected-std.toml` is what sets the defines, a leftover
    // `charybdis.toml` is an error, and `clean` removes the work tree
    let dir = env::temp_dir().join(format!("unprotected-std-config-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src/p")).unwrap();
    fs::write(
        dir.join("src/p/p.s"),
        ".use std.input\n.globl entrypoint\nentrypoint:\n  mov64 r0, 0\n  exit\n",
    )
    .unwrap();
    let run = |arg: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_unprotected-std"))
            .arg(arg)
            .current_dir(&dir)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), stderr)
    };
    let (old, new) = (dir.join("charybdis.toml"), dir.join("unprotected-std.toml"));
    let work = dir.join(".unprotected-std");

    // Neither value is the default, so a config that is not read shows up
    fs::write(&old, "sbpf_version = \"v0\"\nabi = 0\n").unwrap();
    let (ok, stderr) = run("build");
    assert!(
        !ok && stderr.contains("rename it to unprotected-std.toml"),
        "unexpected stderr: {stderr}"
    );

    fs::rename(&old, &new).unwrap();
    let (ok, stderr) = run("build");
    assert!(ok, "{stderr}");
    let prelude = fs::read_to_string(
        work.join(dir.file_name().unwrap())
            .join("src/p/_unprotected_std_prelude.inc"),
    )
    .unwrap();
    assert!(
        prelude.contains(".equ SBPF_VERSION, 0\n") && prelude.contains(".equ ABI, 0\n"),
        "{prelude}"
    );

    let (ok, stderr) = run("clean");
    assert!(ok, "{stderr}");
    assert!(!work.exists(), "clean must remove .unprotected-std");
    let _ = fs::remove_dir_all(&dir);
}

/// Execute Phase 3 `pda.seeds` (with a 29-byte auto-chunked string seed,
/// account key, typed `[sp.id]` stack seed, and scalar `bump:u8` register seed)
/// plus named macro arguments under real LiteSVM.
#[test]
fn phase3_pda_seeds_long_string_and_named_args() {
    if Command::new("sbpf").arg("--version").output().is_err() {
        assert!(
            env::var_os("CI").is_none(),
            "sbpf must be on PATH in CI (refusing to silently skip execution tests)"
        );
        return;
    }

    let program_src = r#"
.use std.lib

.struct VaultState
  id:   u64
  bump: u8
.end

.accounts InitAccts
  payer
  pda VaultState
  system_program
.end

.globl entrypoint
entrypoint:
  DISPATCH ix_init, ix_check

# 0: Find canonical PDA with 29-byte string seed + payer.key + [sp.id],
#    create account using named macro args, and store (id, bump).
.proc ix_init, InitAccts
  .frame
    id:   u64
    pid:  u64
  .end
  require.num_accounts r1, InitAccts.len, err.not_enough_account_keys
  require.ix_data_len r2, 9, err.invalid_instruction_data
  ldxdw r0, [r2 + 1]
  stxdw [sp.id], r0
  stxdw [sp.pid], r5

  acct.load accts, payer=r6, pda=r7, sys=r8
  require.signer payer, err.missing_required_signatures
  require.system_program sys, err.incorrect_program_id, r4

  ldxdw pid=r9, [sp.pid]
  pda.seeds seeds=r1, stage=r2, r0, "charybdis-long-pda-seed-29byt", payer.key, [sp.id]
  pda.find seeds, 3, pid, pda, err.invalid_seeds, err.invalid_seeds

  pda.bump bump=r4
  pda.seeds seeds=r1, stage=r2, r0, "charybdis-long-pda-seed-29byt", payer.key, [sp.id], bump:u8
  sys.create_account_allow_prefund payer: payer, new: pda, sysprog: sys, lamports: 2000000, space: VaultState.size, ownerp: pid, seeds: seeds, nseeds: 4

  ldxdw r3, [sp.id]
  stxdw [pda.data.id], r3
  pda.bump r3
  stxb [pda.data.bump], r3
  mov64 r0, 0
  exit

# 1: Verify PDA via fast sha256 using zero-copy [pda.data.id] + [pda.data.bump]
.proc ix_check, InitAccts
  .frame
    pid: u64
  .end
  stxdw [sp.pid], r5
  acct.load accts, payer=r6, pda=r7, sys=r8
  pda.seeds seeds=r1, stage=r2, r0, "charybdis-long-pda-seed-29byt", payer.key, [pda.data.id], [pda.data.bump]
  ldxdw pid=r3, [sp.pid]
  pda.check seeds, 4, pid, pda, err.invalid_seeds
  mov64 r0, 0
  exit
"#;

    let dir = env::temp_dir().join(format!(
        "unprotected-std-phase3-exec-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src/p3")).unwrap();
    fs::write(dir.join("src/p3/p3.s"), program_src).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_unprotected-std"))
        .arg("build")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "phase3 build failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let elf = fs::read(dir.join("deploy/p3.so")).unwrap();
    let _ = fs::remove_dir_all(&dir);

    let svm = setup(&elf);
    let seed_id = 0x0102_0304_0506_0708u64;
    let (pda, bump) = Pubkey::find_program_address(
        &[
            b"charybdis-long-pda-seed-29byt",
            OWNER.as_ref(),
            &seed_id.to_le_bytes(),
        ],
        &PROGRAM_ID,
    );

    let mut init_data = vec![0u8];
    init_data.extend_from_slice(&seed_id.to_le_bytes());
    let init_res = run(
        &svm,
        &instruction(init_data, true, pda),
        &[
            (OWNER, wallet(10_000_000)),
            (pda, wallet(1)), // 1-lamport prefunded
        ],
    );
    assert_eq!(
        init_res.program_result,
        Ok(()),
        "phase3 init: {:?}",
        init_res.logs
    );
    let created = init_res.get_account(&pda).unwrap().clone();
    assert_eq!(created.owner, PROGRAM_ID);
    assert_eq!(created.lamports, 2_000_001);
    assert_eq!(created.data.len(), 9);
    assert_eq!(read_u64_le(&created.data, 0), seed_id);
    assert_eq!(created.data[8], bump);

    // Check path with stored [pda.data.id] + [pda.data.bump]
    let check_res = run(
        &svm,
        &instruction(vec![1], true, pda),
        &[(OWNER, wallet(10_000_000)), (pda, created.clone())],
    );
    assert_eq!(
        check_res.program_result,
        Ok(()),
        "phase3 check: {:?}",
        check_res.logs
    );

    // Tampered bump in [pda.data.bump] must fail with InvalidSeeds
    let mut bad_pda = created;
    bad_pda.data[8] = bump.wrapping_add(1);
    let bad_res = run(
        &svm,
        &instruction(vec![1], true, pda),
        &[(OWNER, wallet(10_000_000)), (pda, bad_pda)],
    );
    assert_eq!(bad_res.program_result, Err(ProgramError::InvalidSeeds));
}

/// Execute DISPATCH_FROM (including r0 = ix_data_len preservation),
/// require.ptr_neq, std.fail32, and sysvar.rent_min_balance_fast under LiteSVM.
#[test]
fn stdlib_dispatch_from_ptr_neq_fail32_and_rent_fast() {
    if Command::new("sbpf").arg("--version").output().is_err() {
        assert!(
            env::var_os("CI").is_none(),
            "sbpf must be on PATH in CI (refusing to silently skip execution tests)"
        );
        return;
    }

    let program_src = r#"
.use std.lib

.accounts TwoAccts
  a
  b
.end

.globl entrypoint
entrypoint:
  DISPATCH_FROM 1, ix_check_len_and_ptr, ix_rent_fast, ix_fail32, ix_close_zero

# 1: Verifies r0 == ix_data_len from DISPATCH_FROM and require.ptr_neq a, b
.proc ix_check_len_and_ptr, TwoAccts
  require.eq r0, 5, err.invalid_instruction_data
  require.num_accounts r1, TwoAccts.len, err.not_enough_account_keys
  acct.load accts, a=r6, b=r7
  require.ptr_neq a, b, err.invalid_argument
  mov64 r0, 0
  exit

# 2: Computes STD_RENT_MIN_BALANCE_FAST for space=u64 at [r2+1] (optional rate override at [r2+9])
.proc ix_rent_fast, TwoAccts
  ldxdw r6, [r2 + 1]
  STD_STACK_RESET
  STD_STACK_ALLOC RENT_OUT, 8
  sysvar.rent RENT_SLOT
  ldxdw r0, [r2 - 8]
  jne r0, 17, ix_rent_fast_run
  ldxdw r3, [r2 + 9]
  stxdw [r10 - RENT_SLOT + RENT_LAMPORTS_PER_BYTE], r3
ix_rent_fast_run:
  sysvar.rent_min_balance_fast r7, r6, RENT_SLOT, err.arithmetic_overflow
  stxdw [r10 - RENT_OUT], r7
  mov64 r1, r10
  sub64 r1, RENT_OUT
  mov64 r2, 8
  call sol_set_return_data
  mov64 r0, 0
  exit

# 3: Exits with compact 16-byte STD_FAIL32 custom error 42
.proc ix_fail32, TwoAccts
  std.fail32 42

# 4: Closes account a into b with in-instruction data zeroing (STD_ACCT_CLOSE_ZERO)
.proc ix_close_zero, TwoAccts
  acct.load accts, a=r6, b=r7
  acct.close_zero a, b, err.invalid_argument
  # Verify raw buffer byte 0 was zeroed before instruction exit
  ldxb r0, [a + ACCT_DATA + 0]
  exit
"#;

    let dir = env::temp_dir().join(format!("unprotected-std-opt-exec-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src/opt")).unwrap();
    fs::write(dir.join("src/opt/opt.s"), program_src).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_unprotected-std"))
        .arg("build")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "opt build failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let elf = fs::read(dir.join("deploy/opt.so")).unwrap();
    let _ = fs::remove_dir_all(&dir);

    let svm = setup(&elf);
    let acct_a = Pubkey::new_unique();
    let acct_b = Pubkey::new_unique();
    let ix_with = |data: Vec<u8>, a: Pubkey, b: Pubkey| Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(a, false),
            AccountMeta::new_readonly(b, false),
        ],
        data,
    };

    // Tag 0 rejected by DISPATCH_FROM 1
    let r0 = run(&svm, &ix_with(vec![0], acct_a, acct_b), &[]);
    assert_eq!(r0.program_result, Err(ProgramError::InvalidInstructionData));

    // Tag 1 with wrong ix_data_len fails r0 == 5 check
    let r1_bad_len = run(&svm, &ix_with(vec![1, 0, 0], acct_a, acct_b), &[]);
    assert_eq!(
        r1_bad_len.program_result,
        Err(ProgramError::InvalidInstructionData)
    );

    // Tag 1 with distinct accounts passes
    let r1_ok = run(&svm, &ix_with(vec![1, 2, 3, 4, 5], acct_a, acct_b), &[]);
    assert_eq!(r1_ok.program_result, Ok(()), "{:?}", r1_ok.logs);

    // Tag 1 with duplicate accounts fails require.ptr_neq
    let r1_dup = run(&svm, &ix_with(vec![1, 2, 3, 4, 5], acct_a, acct_a), &[]);
    assert_eq!(r1_dup.program_result, Err(ProgramError::InvalidArgument));

    // Tag 2: STD_RENT_MIN_BALANCE_FAST matches Rent::minimum_balance on 2.0 and 1.0,
    // rejects 1.5, rejects space > 10 MiB, and rejects overflowing lamports_per_byte.
    let mut svm_rent = svm.clone();
    let mut rent = svm_rent.get_sysvar::<Rent>();
    for threshold in [2.0_f64, 1.0_f64] {
        #[allow(deprecated)]
        {
            rent.exemption_threshold = threshold.to_le_bytes();
            svm_rent.set_sysvar(&rent);
        }
        for space in [0u64, 165, 10_485_760] {
            let mut rent_ix_data = vec![2u8];
            rent_ix_data.extend_from_slice(&space.to_le_bytes());
            let r2 = run(&svm_rent, &ix_with(rent_ix_data, acct_a, acct_b), &[]);
            assert_eq!(r2.program_result, Ok(()), "{:?}", r2.logs);
            assert_eq!(
                read_u64_le(&r2.return_data, 0),
                rent.minimum_balance(space as usize)
            );
        }
        // Space > 10 MiB rejected
        let mut big_space = vec![2u8];
        big_space.extend_from_slice(&10_485_761u64.to_le_bytes());
        let r2_big = run(&svm_rent, &ix_with(big_space, acct_a, acct_b), &[]);
        assert_eq!(r2_big.program_result, Err(ProgramError::ArithmeticOverflow));
    }

    // Overflowing lamports_per_byte rejected on both 2.0 and 1.0 (injected into
    // the stack Rent slot so LiteSVM's own host rent check doesn't panic first).
    for (threshold, ok_rate, bad_rate) in [
        (2.0_f64, 879_598_564_933u64, 879_598_564_934u64),
        (1.0_f64, 1_759_197_129_867u64, 1_759_197_129_868u64),
    ] {
        let mut rent_t = svm.get_sysvar::<Rent>();
        #[allow(deprecated)]
        {
            rent_t.exemption_threshold = threshold.to_le_bytes();
            svm_rent.set_sysvar(&rent_t);
        }
        let mut ok_ix = vec![2u8];
        ok_ix.extend_from_slice(&10_485_760u64.to_le_bytes());
        ok_ix.extend_from_slice(&ok_rate.to_le_bytes());
        let res_ok = run(&svm_rent, &ix_with(ok_ix, acct_a, acct_b), &[]);
        assert_eq!(res_ok.program_result, Ok(()), "{:?}", res_ok.logs);

        let mut bad_ix = vec![2u8];
        bad_ix.extend_from_slice(&165u64.to_le_bytes());
        bad_ix.extend_from_slice(&bad_rate.to_le_bytes());
        let res_bad = run(&svm_rent, &ix_with(bad_ix, acct_a, acct_b), &[]);
        assert_eq!(
            res_bad.program_result,
            Err(ProgramError::ArithmeticOverflow)
        );
    }

    #[allow(deprecated)]
    {
        rent = svm.get_sysvar::<Rent>();
        rent.exemption_threshold = 1.5_f64.to_le_bytes();
        svm_rent.set_sysvar(&rent);
    }
    let mut exotic_ix_data = vec![2u8];
    exotic_ix_data.extend_from_slice(&165u64.to_le_bytes());
    let r2_exotic = run(&svm_rent, &ix_with(exotic_ix_data, acct_a, acct_b), &[]);
    assert_eq!(
        r2_exotic.program_result,
        Err(ProgramError::ArithmeticOverflow)
    );

    // Tag 3: STD_FAIL32 returns ProgramError::Custom(42)
    let r3 = run(&svm, &ix_with(vec![3], acct_a, acct_b), &[]);
    assert_eq!(r3.program_result, Err(ProgramError::Custom(42)));

    // Tag 4: STD_ACCT_CLOSE_ZERO drains lamports and zeroes data buffer in-instruction
    let close_ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(acct_a, false),
            AccountMeta::new(acct_b, false),
        ],
        data: vec![4],
    };
    let r4 = run(
        &svm,
        &close_ix,
        &[
            (
                acct_a,
                Account {
                    lamports: 2_000_000,
                    data: vec![0x5a; 32],
                    owner: PROGRAM_ID,
                    ..Account::default()
                },
            ),
            (acct_b, wallet(1_000_000)),
        ],
    );
    assert_eq!(r4.program_result, Ok(()), "{:?}", r4.logs);
    assert_eq!(r4.get_account(&acct_b).unwrap().lamports, 3_000_000);
    assert_eq!(r4.get_account(&acct_a).map(|a| a.lamports).unwrap_or(0), 0);
}
