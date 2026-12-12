//! `env` 高层模块测试：命令行参数与环境变量。

#![cfg(all(feature = "env", any(unix, windows)))]

use lib_unknown_sys::env;

#[test]
fn args_match_std() {
    let args = env::args().unwrap();
    let std_args: Vec<String> = std::env::args().collect();
    assert_eq!(args, std_args);
    assert!(!args.is_empty());
}

#[test]
fn var_vars_and_missing_entry() {
    let key = format!("LIB_UNKNOWN_ENV_TEST_{}", std::process::id());
    // SAFETY: 该测试变量名带进程号，测试内单线程写入后再读取；不与其他测试共享。
    unsafe {
        std::env::set_var(&key, "value-123");
    }

    assert_eq!(env::var(&key).unwrap().as_deref(), Some("value-123"));
    assert_eq!(
        env::var("LIB_UNKNOWN_ENV_DEFINITELY_MISSING_XYZ").unwrap(),
        None
    );

    let vars = env::vars().unwrap();
    assert!(
        vars.iter()
            .any(|(name, value)| name == &key && value == "value-123")
    );

    // SAFETY: 同上，测试完成后移除本测试独有的变量。
    unsafe {
        std::env::remove_var(&key);
    }
}

#[test]
fn invalid_names_are_rejected() {
    let result = env::var("A\0B");
    assert_eq!(
        result.unwrap_err().kind(),
        lib_unknown_sys::io::ErrorKind::InvalidInput
    );
}
