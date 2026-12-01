//! 本文件核心作用：管理员密码验证弹窗与极简版三标签隐藏总控制台（软件分类与链接/提取码管理、自定义系统镜像、蓝奏域名容灾与密码设置）。

use std::cell::Cell;
use std::sync::mpsc::{self, Receiver};

use lr_core::custom_software_deploy::{CustomDeployKind, InstallDrivePreference};
use lr_core::download_integrity::validate_download_url;
use lr_core::lanzou_parser::{
    is_lanzou_folder_url, is_lanzou_url, normalize_mirror_domain_entry, parse_batch_share_entries,
    parse_pasted_share_entry, LanzouFolderItem,
};
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows::Win32::UI::Controls::{
    LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW, LVIF_TEXT, LVIS_SELECTED, LVITEMW, LVM_DELETEALLITEMS,
    LVM_INSERTCOLUMNW, LVM_INSERTITEMW, LVM_SETCOLUMNWIDTH, LVM_SETEXTENDEDLISTVIEWSTYLE,
    LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_REPORT, LVS_SHOWSELALWAYS, LVS_SINGLESEL,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    GetClientRect, GetWindowTextLengthW, GetWindowTextW, MoveWindow, SendMessageW, SetWindowTextW,
    ShowWindow, BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BS_AUTORADIOBUTTON, BS_OWNERDRAW,
    CBN_SELCHANGE, CBS_DROPDOWNLIST, EN_CHANGE, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_WANTRETURN, SW_HIDE, SW_SHOW, SW_SHOWNORMAL, WS_BORDER, WS_GROUP, WS_TABSTOP, WS_VSCROLL,
};

use super::controls::{child, wide};
use super::dialog::{DialogButtons, DialogResult, DialogShell, DialogSpec};
use super::layout::LayoutMetrics;
use super::theme::{apply_control_theme, apply_list_view_theme, NativeControlKind, Palette};
use super::GetDpiForWindow;
use crate::core::local_software_catalog::{
    ensure_executable_custom_apps_dirs, save_master_catalog_at, update_master_catalog_password,
    CustomMasterCatalog, CustomSystemImageEntry, ManagedSoftwareCategory, UserSoftwareEntry,
};
use crate::download::lanzou::{probe_software_link, SoftwareLinkHealth};

const ES_PASSWORD_STYLE: i32 = 0x0020;

const CB_ADDSTRING: u32 = 0x0143;
const CB_GETCURSEL: u32 = 0x0147;
const CB_RESETCONTENT: u32 = 0x014B;
const CB_SETCURSEL: u32 = 0x014E;
const LVM_SETITEMSTATE: u32 = 0x102B;
const LVM_GETNEXTITEM: u32 = 0x100C;
const LVNI_SELECTED: isize = 0x0002;

// 管理员密码弹窗控件 ID
const ID_AUTH_PROMPT: u16 = 65_089;
const ID_AUTH_PASSWORD_EDIT: u16 = 65_090;

// 三标签主控制台顶部标签 ID
const ID_MGR_TAB_SW: u16 = 65_100;
const ID_MGR_TAB_SYS: u16 = 65_101;
const ID_MGR_TAB_SETTINGS: u16 = 65_102;

// Tab 1: 软件分类与软件管理（精简版：名称 + 分类 + 链接 + 可选提取码）
const ID_CAT_LIST: u16 = 65_110;
const ID_CAT_NAME_EDIT: u16 = 65_111;
const ID_CAT_ADD: u16 = 65_112;
const ID_CAT_RENAME: u16 = 65_113;
const ID_CAT_DELETE: u16 = 65_114;
const ID_CAT_UP: u16 = 65_115;
const ID_CAT_DOWN: u16 = 65_116;

const ID_SW_SEARCH_EDIT: u16 = 65_120;
const ID_SW_LIST: u16 = 65_121;
const ID_SW_NEW: u16 = 65_122;
const ID_SW_DELETE: u16 = 65_123;
const ID_SW_UP: u16 = 65_124;
const ID_SW_DOWN: u16 = 65_125;
const ID_SW_TOGGLE_BATCH: u16 = 65_126;

const ID_SW_NAME_EDIT: u16 = 65_130;
const ID_SW_CAT_COMBO: u16 = 65_131;
const ID_SW_URL_EDIT: u16 = 65_132;
const ID_SW_TEST_LINK: u16 = 65_133;
const ID_SW_CODE_EDIT: u16 = 65_134;
const ID_SW_SAVE_ITEM: u16 = 65_140;

const ID_SW_BATCH_FOLDER_URL: u16 = 65_141;
const ID_SW_BATCH_FOLDER_CODE: u16 = 65_142;
const ID_SW_FETCH_FOLDER: u16 = 65_143;
const ID_SW_BATCH_TEXT: u16 = 65_144;
const ID_SW_CONFIRM_BATCH: u16 = 65_145;
const ID_SW_CANCEL_BATCH: u16 = 65_146;

// Tab 2: 自定义系统镜像管理
const ID_SYS_SEARCH_EDIT: u16 = 65_150;
const ID_SYS_LIST: u16 = 65_151;
const ID_SYS_NEW: u16 = 65_152;
const ID_SYS_DELETE: u16 = 65_153;
const ID_SYS_UP: u16 = 65_154;
const ID_SYS_DOWN: u16 = 65_155;
const ID_SYS_NAME_EDIT: u16 = 65_156;
const ID_SYS_TAG_EDIT: u16 = 65_157;
const ID_SYS_URL_EDIT: u16 = 65_158;
const ID_SYS_TEST_LINK: u16 = 65_159;
const ID_SYS_CODE_EDIT: u16 = 65_160;
const ID_SYS_FILENAME_EDIT: u16 = 65_161;
const ID_SYS_SHA256_EDIT: u16 = 65_162;
const ID_SYS_SAVE_ITEM: u16 = 65_163;

// Tab 3: 蓝奏备用域名、本地目录策略与管理员密码
const ID_SET_LOC_D: u16 = 65_170;
const ID_SET_LOC_C: u16 = 65_171;
const ID_SET_LOC_CUSTOM: u16 = 65_172;
const ID_SET_LOC_EDIT: u16 = 65_173;
const ID_SET_LOC_BROWSE: u16 = 65_174;
const ID_SET_OPEN_LOCAL_DIR: u16 = 65_175;
const ID_SET_OLD_PWD_EDIT: u16 = 65_176;
const ID_SET_NEW_PWD_EDIT: u16 = 65_177;
const ID_SET_CONFIRM_PWD_EDIT: u16 = 65_178;
const ID_SET_CHANGE_PWD_BTN: u16 = 65_179;
const ID_SET_LANZOU_DOMAINS_EDIT: u16 = 65_180;
const ID_SET_EXPORT_CATALOG: u16 = 65_185;
const ID_SET_IMPORT_CATALOG: u16 = 65_186;
const ID_SET_OPEN_CATALOG_DIR: u16 = 65_187;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminAuthIntent {
    Authenticated,
    Cancel,
}

pub struct NativeAdminAuthDialog {
    pub shell: DialogShell,
    expected_salt: String,
    expected_sha256: String,
    prompt_label: HWND,
    password_edit: HWND,
}

impl NativeAdminAuthDialog {
    pub unsafe fn create(
        owner: HWND,
        expected_salt: &str,
        expected_sha256: &str,
    ) -> windows::core::Result<Self> {
        let mut shell = DialogShell::create(
            owner,
            DialogSpec {
                window_title: crate::tr!("管理员身份验证"),
                title: crate::tr!("管理员身份验证"),
                description: crate::tr!(
                    "请输入管理员密码以进入“自定义镜像与软件总控制台”（快捷键 Ctrl+Shift+M）。"
                ),
                width: 440,
                height: 230,
                buttons: DialogButtons {
                    primary: crate::tr!("验证进入"),
                    secondary: None,
                    cancel: Some(crate::tr!("取消")),
                },
            },
        )?;
        shell.set_primary_closes(false);

        let parent = shell.content();
        let prompt_label = child(
            parent,
            w!("STATIC"),
            &crate::tr!("管理员密码:"),
            0,
            ID_AUTH_PROMPT,
        )?;
        let password_edit = child(
            parent,
            w!("EDIT"),
            "",
            ES_PASSWORD_STYLE | ES_AUTOHSCROLL | WS_BORDER.0 as i32 | WS_TABSTOP.0 as i32,
            ID_AUTH_PASSWORD_EDIT,
        )?;

        let dialog = Self {
            shell,
            expected_salt: expected_salt.to_string(),
            expected_sha256: expected_sha256.to_string(),
            prompt_label,
            password_edit,
        };
        apply_control_theme(
            dialog.password_edit,
            Palette::system(),
            NativeControlKind::Field,
        );
        dialog.layout();
        Ok(dialog)
    }

    pub unsafe fn show_modeless(&mut self) {
        self.layout();
        self.shell.show_modeless();
        let _ = SetFocus(self.password_edit);
    }

    pub unsafe fn layout(&self) {
        let dpi = GetDpiForWindow(self.shell.hwnd()).max(96);
        let m = LayoutMetrics::for_dpi(dpi);
        let mut rect = RECT::default();
        let _ = GetClientRect(self.shell.content(), &mut rect);
        let width = rect.right.max(0);
        let label_w = scale(96, dpi);
        let field_h = m.field_height.max(scale(28, dpi));
        let top_y = scale(12, dpi);

        let _ = MoveWindow(
            self.prompt_label,
            0,
            top_y + scale(4, dpi),
            label_w,
            field_h,
            true,
        );
        let _ = MoveWindow(
            self.password_edit,
            label_w + scale(8, dpi),
            top_y,
            (width - label_w - scale(8, dpi)).max(120),
            field_h,
            true,
        );
    }

    pub unsafe fn take_intent(&mut self) -> Option<AdminAuthIntent> {
        match self.shell.take_result()? {
            DialogResult::Primary => {
                let candidate = read_window_text(self.password_edit);
                if lr_core::admin_vault::verify_salted_password(
                    &self.expected_salt,
                    &self.expected_sha256,
                    &candidate,
                ) {
                    set_window_text(self.password_edit, "");
                    self.shell.hide_modeless();
                    Some(AdminAuthIntent::Authenticated)
                } else {
                    set_window_text(self.password_edit, "");
                    self.shell.relocalize(
                        &crate::tr!("管理员身份验证"),
                        &crate::tr!("管理员身份验证"),
                        &crate::tr!("管理员密码错误，请重新输入。"),
                        &crate::tr!("验证进入"),
                    );
                    let _ = SetFocus(self.password_edit);
                    None
                }
            }
            DialogResult::Secondary | DialogResult::Cancel => Some(AdminAuthIntent::Cancel),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConsoleTab {
    SoftwareCatalog,
    CustomSystems,
    SettingsAndPassword,
}

#[derive(Clone, Debug)]
pub enum SoftwareManagerIntent {
    Apply { catalog: CustomMasterCatalog },
    Close,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AsyncTarget {
    SoftwareLink,
    SystemLink,
}

enum SwmAsyncResult {
    TestLink {
        target: AsyncTarget,
        ok: bool,
        message: String,
        resolved_name: Option<String>,
        effective_url: Option<String>,
    },
    FetchFolder {
        result: Result<Vec<LanzouFolderItem>, String>,
        extraction_code: String,
    },
}

pub struct NativeSoftwareManagerDialog {
    pub shell: DialogShell,
    catalog: CustomMasterCatalog,
    active_tab: ConsoleTab,
    selected_cat: usize,
    selected_sw: Option<usize>,
    visible_sw_indices: Vec<usize>,
    selected_sys: Option<usize>,
    visible_sys_indices: Vec<usize>,
    batch_mode: bool,
    async_rx: Option<Receiver<SwmAsyncResult>>,
    list_update_guard: Cell<bool>,

    // 顶部三标签按钮
    tab_sw: HWND,
    tab_sys: HWND,
    tab_settings: HWND,

    // Tab 1: 软件分类 + 搜索与软件列表
    lbl_cat_title: HWND,
    cat_list: HWND,
    cat_name_edit: HWND,
    btn_cat_add: HWND,
    btn_cat_rename: HWND,
    btn_cat_delete: HWND,
    btn_cat_up: HWND,
    btn_cat_down: HWND,

    lbl_sw_search: HWND,
    sw_search_edit: HWND,
    sw_list: HWND,
    btn_sw_new: HWND,
    btn_sw_delete: HWND,
    btn_sw_up: HWND,
    btn_sw_down: HWND,
    btn_sw_batch: HWND,

    // Tab 1 右侧：极简单条软件编辑（名称 + 分类 + 链接 + 可选提取码）
    lbl_sw_name: HWND,
    sw_name_edit: HWND,
    lbl_sw_cat: HWND,
    sw_cat_combo: HWND,
    lbl_sw_url: HWND,
    sw_url_edit: HWND,
    btn_sw_test_link: HWND,
    lbl_sw_code: HWND,
    sw_code_edit: HWND,
    lbl_sw_mode_hint: HWND,
    btn_sw_save_item: HWND,

    // Tab 1 右侧：批量导入面板
    lbl_batch_folder: HWND,
    batch_folder_url: HWND,
    lbl_batch_code: HWND,
    batch_folder_code: HWND,
    btn_fetch_folder: HWND,
    lbl_batch_hint: HWND,
    batch_text: HWND,
    btn_confirm_batch: HWND,
    btn_cancel_batch: HWND,

    // Tab 2: 自定义系统镜像管理
    lbl_sys_search: HWND,
    sys_search_edit: HWND,
    sys_list: HWND,
    btn_sys_new: HWND,
    btn_sys_delete: HWND,
    btn_sys_up: HWND,
    btn_sys_down: HWND,

    lbl_sys_name: HWND,
    sys_name_edit: HWND,
    lbl_sys_tag: HWND,
    sys_tag_edit: HWND,
    lbl_sys_url: HWND,
    sys_url_edit: HWND,
    btn_sys_test_link: HWND,
    lbl_sys_code: HWND,
    sys_code_edit: HWND,
    lbl_sys_filename: HWND,
    sys_filename_edit: HWND,
    lbl_sys_sha256: HWND,
    sys_sha256_edit: HWND,
    btn_sys_save_item: HWND,

    // Tab 3: 蓝奏云备用域名池、离线目录偏好与管理员密码
    lbl_domains_title: HWND,
    domains_edit: HWND,
    lbl_loc_title: HWND,
    loc_d: HWND,
    loc_c: HWND,
    loc_custom: HWND,
    loc_edit: HWND,
    btn_loc_browse: HWND,
    btn_open_local_dir: HWND,
    btn_export_catalog: HWND,
    btn_import_catalog: HWND,
    btn_open_catalog_dir: HWND,

    lbl_pwd_title: HWND,
    lbl_old_pwd: HWND,
    old_pwd_edit: HWND,
    lbl_new_pwd: HWND,
    new_pwd_edit: HWND,
    lbl_confirm_pwd: HWND,
    confirm_pwd_edit: HWND,
    btn_change_pwd: HWND,
}

impl NativeSoftwareManagerDialog {
    pub fn owns_command(command_id: u16) -> bool {
        (ID_MGR_TAB_SW..=ID_SET_OPEN_CATALOG_DIR).contains(&command_id)
    }

    pub fn owns_list(&self, control: HWND) -> bool {
        control == self.cat_list || control == self.sw_list || control == self.sys_list
    }

    pub unsafe fn create(
        owner: HWND,
        initial_catalog: &CustomMasterCatalog,
    ) -> windows::core::Result<Self> {
        let mut catalog = initial_catalog.clone();
        catalog.normalize();
        if catalog.software_categories.is_empty() {
            catalog.software_categories.push(ManagedSoftwareCategory {
                id: "cat_default".into(),
                name: "常用软件".into(),
                description: String::new(),
                items: Vec::new(),
            });
        }

        let mut shell = DialogShell::create(
            owner,
            DialogSpec {
                window_title: crate::tr!("自定义镜像与软件总控制台"),
                title: crate::tr!("自定义镜像与软件总控制台"),
                description: crate::tr!(
                    "所有配置加密保存至 bin\\custom_catalog.dat；软件条目采用“链接 + 可选提取码”统一模式，前台带呼吸灯自动探活与蓝奏域名切换。"
                ),
                width: 980,
                height: 680,
                buttons: DialogButtons {
                    primary: crate::tr!("保存全部配置"),
                    secondary: None,
                    cancel: Some(crate::tr!("取消")),
                },
            },
        )?;
        shell.set_primary_closes(false);

        let p = shell.content();
        let btn_style = BS_OWNERDRAW | WS_TABSTOP.0 as i32;
        let edit_style = ES_AUTOHSCROLL | WS_BORDER.0 as i32 | WS_TABSTOP.0 as i32;
        let multiline_style = ES_MULTILINE
            | ES_AUTOVSCROLL
            | ES_WANTRETURN
            | WS_VSCROLL.0 as i32
            | WS_BORDER.0 as i32
            | WS_TABSTOP.0 as i32;
        let list_style = (LVS_REPORT | LVS_SHOWSELALWAYS | LVS_SINGLESEL) as i32
            | WS_BORDER.0 as i32
            | WS_TABSTOP.0 as i32;

        // 顶部 3 个功能标签按钮
        let tab_sw = child(
            p,
            w!("BUTTON"),
            &crate::tr!("[当前] 软件分类与链接"),
            btn_style,
            ID_MGR_TAB_SW,
        )?;
        let tab_sys = child(
            p,
            w!("BUTTON"),
            &crate::tr!("自定义系统镜像"),
            btn_style,
            ID_MGR_TAB_SYS,
        )?;
        let tab_settings = child(
            p,
            w!("BUTTON"),
            &crate::tr!("蓝奏域名与系统设置"),
            btn_style,
            ID_MGR_TAB_SETTINGS,
        )?;

        // Tab 1: 分类列表及管理按钮
        let lbl_cat_title = child(p, w!("STATIC"), &crate::tr!("软件分类:"), 0, 65_200)?;
        let cat_list = child(p, w!("SysListView32"), "", list_style, ID_CAT_LIST)?;
        let cat_name_edit = child(p, w!("EDIT"), "", edit_style, ID_CAT_NAME_EDIT)?;
        let btn_cat_add = child(p, w!("BUTTON"), &crate::tr!("新增"), btn_style, ID_CAT_ADD)?;
        let btn_cat_rename = child(
            p,
            w!("BUTTON"),
            &crate::tr!("改名"),
            btn_style,
            ID_CAT_RENAME,
        )?;
        let btn_cat_delete = child(
            p,
            w!("BUTTON"),
            &crate::tr!("删除"),
            btn_style,
            ID_CAT_DELETE,
        )?;
        let btn_cat_up = child(p, w!("BUTTON"), &crate::tr!("上移"), btn_style, ID_CAT_UP)?;
        let btn_cat_down = child(p, w!("BUTTON"), &crate::tr!("下移"), btn_style, ID_CAT_DOWN)?;

        // Tab 1: 软件搜索、软件列表及操作按钮
        let lbl_sw_search = child(p, w!("STATIC"), &crate::tr!("筛选:"), 0, 65_201)?;
        let sw_search_edit = child(p, w!("EDIT"), "", edit_style, ID_SW_SEARCH_EDIT)?;
        let sw_list = child(p, w!("SysListView32"), "", list_style, ID_SW_LIST)?;
        let btn_sw_new = child(
            p,
            w!("BUTTON"),
            &crate::tr!("新增软件"),
            btn_style,
            ID_SW_NEW,
        )?;
        let btn_sw_delete = child(
            p,
            w!("BUTTON"),
            &crate::tr!("删除软件"),
            btn_style,
            ID_SW_DELETE,
        )?;
        let btn_sw_up = child(p, w!("BUTTON"), &crate::tr!("上移"), btn_style, ID_SW_UP)?;
        let btn_sw_down = child(p, w!("BUTTON"), &crate::tr!("下移"), btn_style, ID_SW_DOWN)?;
        let btn_sw_batch = child(
            p,
            w!("BUTTON"),
            &crate::tr!("批量导入"),
            btn_style,
            ID_SW_TOGGLE_BATCH,
        )?;

        // Tab 1: 极简单条软件编辑器
        let lbl_sw_name = child(p, w!("STATIC"), &crate::tr!("软件名称:"), 0, 65_202)?;
        let sw_name_edit = child(p, w!("EDIT"), "", edit_style, ID_SW_NAME_EDIT)?;
        let lbl_sw_cat = child(p, w!("STATIC"), &crate::tr!("所属分类:"), 0, 65_203)?;
        let sw_cat_combo = child(
            p,
            w!("COMBOBOX"),
            "",
            CBS_DROPDOWNLIST | WS_TABSTOP.0 as i32 | WS_VSCROLL.0 as i32,
            ID_SW_CAT_COMBO,
        )?;
        let lbl_sw_url = child(p, w!("STATIC"), &crate::tr!("分享/官方链接:"), 0, 65_204)?;
        let sw_url_edit = child(p, w!("EDIT"), "", edit_style, ID_SW_URL_EDIT)?;
        let btn_sw_test_link = child(
            p,
            w!("BUTTON"),
            &crate::tr!("检测链接"),
            btn_style,
            ID_SW_TEST_LINK,
        )?;
        let lbl_sw_code = child(p, w!("STATIC"), &crate::tr!("提取码(选填):"), 0, 65_205)?;
        let sw_code_edit = child(p, w!("EDIT"), "", edit_style, ID_SW_CODE_EDIT)?;
        let lbl_sw_mode_hint = child(
            p,
            w!("STATIC"),
            &crate::tr!(
                "支持蓝奏云、官网(如 im.qq.com / pc.weixin.qq.com)或网盘链接；前台自动亮呼吸灯探活，点击即复制提取码并用浏览器打开。"
            ),
            0,
            65_206,
        )?;
        let btn_sw_save_item = child(
            p,
            w!("BUTTON"),
            &crate::tr!("保存当前软件"),
            btn_style,
            ID_SW_SAVE_ITEM,
        )?;

        // Tab 1: 批量导入面板
        let lbl_batch_folder = child(p, w!("STATIC"), &crate::tr!("蓝奏文件夹链接:"), 0, 65_207)?;
        let batch_folder_url = child(p, w!("EDIT"), "", edit_style, ID_SW_BATCH_FOLDER_URL)?;
        let lbl_batch_code = child(p, w!("STATIC"), &crate::tr!("密码(选填):"), 0, 65_208)?;
        let batch_folder_code = child(p, w!("EDIT"), "", edit_style, ID_SW_BATCH_FOLDER_CODE)?;
        let btn_fetch_folder = child(
            p,
            w!("BUTTON"),
            &crate::tr!("读取文件夹"),
            btn_style,
            ID_SW_FETCH_FOLDER,
        )?;
        let lbl_batch_hint = child(
            p,
            w!("STATIC"),
            &crate::tr!("每行一条“名称|链接|提取码”或直接粘贴蓝奏云分享文本:"),
            0,
            65_209,
        )?;
        let batch_text = child(p, w!("EDIT"), "", multiline_style, ID_SW_BATCH_TEXT)?;
        let btn_confirm_batch = child(
            p,
            w!("BUTTON"),
            &crate::tr!("导入到当前分类"),
            btn_style,
            ID_SW_CONFIRM_BATCH,
        )?;
        let btn_cancel_batch = child(
            p,
            w!("BUTTON"),
            &crate::tr!("返回编辑"),
            btn_style,
            ID_SW_CANCEL_BATCH,
        )?;

        // Tab 2: 自定义系统镜像管理
        let lbl_sys_search = child(p, w!("STATIC"), &crate::tr!("筛选:"), 0, 65_210)?;
        let sys_search_edit = child(p, w!("EDIT"), "", edit_style, ID_SYS_SEARCH_EDIT)?;
        let sys_list = child(p, w!("SysListView32"), "", list_style, ID_SYS_LIST)?;
        let btn_sys_new = child(
            p,
            w!("BUTTON"),
            &crate::tr!("新增镜像"),
            btn_style,
            ID_SYS_NEW,
        )?;
        let btn_sys_delete = child(
            p,
            w!("BUTTON"),
            &crate::tr!("删除镜像"),
            btn_style,
            ID_SYS_DELETE,
        )?;
        let btn_sys_up = child(p, w!("BUTTON"), &crate::tr!("上移"), btn_style, ID_SYS_UP)?;
        let btn_sys_down = child(p, w!("BUTTON"), &crate::tr!("下移"), btn_style, ID_SYS_DOWN)?;

        let lbl_sys_name = child(p, w!("STATIC"), &crate::tr!("镜像名称:"), 0, 65_211)?;
        let sys_name_edit = child(p, w!("EDIT"), "", edit_style, ID_SYS_NAME_EDIT)?;
        let lbl_sys_tag = child(p, w!("STATIC"), &crate::tr!("系统标签:"), 0, 65_212)?;
        let sys_tag_edit = child(p, w!("EDIT"), "Win11", edit_style, ID_SYS_TAG_EDIT)?;
        let lbl_sys_url = child(p, w!("STATIC"), &crate::tr!("网页/分享链接:"), 0, 65_213)?;
        let sys_url_edit = child(p, w!("EDIT"), "", edit_style, ID_SYS_URL_EDIT)?;
        let btn_sys_test_link = child(
            p,
            w!("BUTTON"),
            &crate::tr!("检测链接"),
            btn_style,
            ID_SYS_TEST_LINK,
        )?;
        let lbl_sys_code = child(p, w!("STATIC"), &crate::tr!("提取码(选填):"), 0, 65_214)?;
        let sys_code_edit = child(p, w!("EDIT"), "", edit_style, ID_SYS_CODE_EDIT)?;
        let lbl_sys_filename = child(p, w!("STATIC"), &crate::tr!("保存文件名:"), 0, 65_215)?;
        let sys_filename_edit = child(p, w!("EDIT"), "", edit_style, ID_SYS_FILENAME_EDIT)?;
        let lbl_sys_sha256 = child(p, w!("STATIC"), &crate::tr!("SHA-256(选填):"), 0, 65_216)?;
        let sys_sha256_edit = child(p, w!("EDIT"), "", edit_style, ID_SYS_SHA256_EDIT)?;
        let btn_sys_save_item = child(
            p,
            w!("BUTTON"),
            &crate::tr!("保存当前镜像"),
            btn_style,
            ID_SYS_SAVE_ITEM,
        )?;

        // Tab 3: 蓝奏备用域名池、本地离线预装目录策略与管理员密码修改
        let lbl_domains_title = child(
            p,
            w!("STATIC"),
            &crate::tr!(
                "蓝奏云自定义备用域名（每行一个，如 www.lanzoui.com；已内置 13 个活跃域名自动轮换）："
            ),
            0,
            65_217,
        )?;
        let domains_edit = child(
            p,
            w!("EDIT"),
            &catalog.custom_lanzou_domains.join("\r\n"),
            multiline_style,
            ID_SET_LANZOU_DOMAINS_EDIT,
        )?;

        let lbl_loc_title = child(
            p,
            w!("STATIC"),
            &crate::tr!("本地离线 preinstall (custom_apps) 默认安装目录策略:"),
            0,
            65_218,
        )?;
        let loc_d = child(
            p,
            w!("BUTTON"),
            &crate::tr!("默认安装到 D:\\Program Files（无D盘自动转C盘）"),
            BS_AUTORADIOBUTTON | WS_GROUP.0 as i32 | WS_TABSTOP.0 as i32,
            ID_SET_LOC_D,
        )?;
        let loc_c = child(
            p,
            w!("BUTTON"),
            &crate::tr!("固定安装到 C:\\Program Files"),
            BS_AUTORADIOBUTTON | WS_TABSTOP.0 as i32,
            ID_SET_LOC_C,
        )?;
        let loc_custom = child(
            p,
            w!("BUTTON"),
            &crate::tr!("自定义目录:"),
            BS_AUTORADIOBUTTON | WS_TABSTOP.0 as i32,
            ID_SET_LOC_CUSTOM,
        )?;
        let loc_edit = child(p, w!("EDIT"), "", edit_style, ID_SET_LOC_EDIT)?;
        let btn_loc_browse = child(
            p,
            w!("BUTTON"),
            &crate::tr!("浏览..."),
            btn_style,
            ID_SET_LOC_BROWSE,
        )?;
        let btn_open_local_dir = child(
            p,
            w!("BUTTON"),
            &crate::tr!("打开 custom_apps 目录"),
            btn_style,
            ID_SET_OPEN_LOCAL_DIR,
        )?;
        let btn_open_catalog_dir = child(
            p,
            w!("BUTTON"),
            &crate::tr!("定位配置文件"),
            btn_style,
            ID_SET_OPEN_CATALOG_DIR,
        )?;
        let btn_export_catalog = child(
            p,
            w!("BUTTON"),
            &crate::tr!("导出配置备份..."),
            btn_style,
            ID_SET_EXPORT_CATALOG,
        )?;
        let btn_import_catalog = child(
            p,
            w!("BUTTON"),
            &crate::tr!("导入配置备份..."),
            btn_style,
            ID_SET_IMPORT_CATALOG,
        )?;

        let lbl_pwd_title = child(
            p,
            w!("STATIC"),
            &crate::tr!("修改管理员控制台密码（修改后请点“保存全部配置”）:"),
            0,
            65_219,
        )?;
        let lbl_old_pwd = child(p, w!("STATIC"), &crate::tr!("当前密码:"), 0, 65_220)?;
        let old_pwd_edit = child(
            p,
            w!("EDIT"),
            "",
            ES_PASSWORD_STYLE | edit_style,
            ID_SET_OLD_PWD_EDIT,
        )?;
        let lbl_new_pwd = child(p, w!("STATIC"), &crate::tr!("新密码(>=4位):"), 0, 65_221)?;
        let new_pwd_edit = child(
            p,
            w!("EDIT"),
            "",
            ES_PASSWORD_STYLE | edit_style,
            ID_SET_NEW_PWD_EDIT,
        )?;
        let lbl_confirm_pwd = child(p, w!("STATIC"), &crate::tr!("确认新密码:"), 0, 65_222)?;
        let confirm_pwd_edit = child(
            p,
            w!("EDIT"),
            "",
            ES_PASSWORD_STYLE | edit_style,
            ID_SET_CONFIRM_PWD_EDIT,
        )?;
        let btn_change_pwd = child(
            p,
            w!("BUTTON"),
            &crate::tr!("确认修改密码"),
            btn_style,
            ID_SET_CHANGE_PWD_BTN,
        )?;

        let mut dialog = Self {
            shell,
            catalog,
            active_tab: ConsoleTab::SoftwareCatalog,
            selected_cat: 0,
            selected_sw: None,
            visible_sw_indices: Vec::new(),
            selected_sys: None,
            visible_sys_indices: Vec::new(),
            batch_mode: false,
            async_rx: None,
            list_update_guard: Cell::new(false),
            tab_sw,
            tab_sys,
            tab_settings,
            lbl_cat_title,
            cat_list,
            cat_name_edit,
            btn_cat_add,
            btn_cat_rename,
            btn_cat_delete,
            btn_cat_up,
            btn_cat_down,
            lbl_sw_search,
            sw_search_edit,
            sw_list,
            btn_sw_new,
            btn_sw_delete,
            btn_sw_up,
            btn_sw_down,
            btn_sw_batch,
            lbl_sw_name,
            sw_name_edit,
            lbl_sw_cat,
            sw_cat_combo,
            lbl_sw_url,
            sw_url_edit,
            btn_sw_test_link,
            lbl_sw_code,
            sw_code_edit,
            lbl_sw_mode_hint,
            btn_sw_save_item,
            lbl_batch_folder,
            batch_folder_url,
            lbl_batch_code,
            batch_folder_code,
            btn_fetch_folder,
            lbl_batch_hint,
            batch_text,
            btn_confirm_batch,
            btn_cancel_batch,
            lbl_sys_search,
            sys_search_edit,
            sys_list,
            btn_sys_new,
            btn_sys_delete,
            btn_sys_up,
            btn_sys_down,
            lbl_sys_name,
            sys_name_edit,
            lbl_sys_tag,
            sys_tag_edit,
            lbl_sys_url,
            sys_url_edit,
            btn_sys_test_link,
            lbl_sys_code,
            sys_code_edit,
            lbl_sys_filename,
            sys_filename_edit,
            lbl_sys_sha256,
            sys_sha256_edit,
            btn_sys_save_item,
            lbl_domains_title,
            domains_edit,
            lbl_loc_title,
            loc_d,
            loc_c,
            loc_custom,
            loc_edit,
            btn_loc_browse,
            btn_open_local_dir,
            btn_export_catalog,
            btn_import_catalog,
            btn_open_catalog_dir,
            lbl_pwd_title,
            lbl_old_pwd,
            old_pwd_edit,
            lbl_new_pwd,
            new_pwd_edit,
            lbl_confirm_pwd,
            confirm_pwd_edit,
            btn_change_pwd,
        };

        dialog.init_lists();
        dialog.init_location_controls();
        dialog.refresh_cat_list();
        dialog.refresh_sw_list();
        dialog.refresh_sys_list();
        dialog.sync_sw_editor_from_selection();
        dialog.sync_sys_editor_from_selection();
        dialog.apply_theme();
        dialog.update_tab_titles();
        dialog.update_visibility();
        dialog.layout();
        Ok(dialog)
    }

    pub unsafe fn show_modeless(&mut self) {
        self.layout();
        self.shell.show_modeless();
    }

    unsafe fn init_lists(&self) {
        let ex_style = LPARAM((LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER) as isize);
        for list in [self.cat_list, self.sw_list, self.sys_list] {
            let _ = SendMessageW(list, LVM_SETEXTENDEDLISTVIEWSTYLE, WPARAM(0), ex_style);
        }
        insert_column(self.cat_list, 0, &crate::tr!("分类名称 (数量)"), 155);
        insert_column(self.sw_list, 0, &crate::tr!("软件名称"), 165);
        insert_column(self.sw_list, 1, &crate::tr!("提取码"), 70);
        insert_column(self.sys_list, 0, &crate::tr!("系统镜像名称"), 225);
        insert_column(self.sys_list, 1, &crate::tr!("标签"), 75);
    }

    unsafe fn init_location_controls(&mut self) {
        let loc = self.catalog.location.clone();
        set_window_text(self.loc_edit, &loc.custom_directory);
        set_check(
            self.loc_d,
            loc.preference == InstallDrivePreference::PreferDDrive,
        );
        set_check(
            self.loc_c,
            loc.preference == InstallDrivePreference::ForceCDrive,
        );
        set_check(
            self.loc_custom,
            loc.preference == InstallDrivePreference::CustomPath,
        );
        self.sync_location_enablement();
    }

    unsafe fn sync_location_enablement(&mut self) {
        let custom = get_check(self.loc_custom);
        self.catalog.location.preference = if get_check(self.loc_d) {
            InstallDrivePreference::PreferDDrive
        } else if get_check(self.loc_c) {
            InstallDrivePreference::ForceCDrive
        } else {
            InstallDrivePreference::CustomPath
        };
        self.catalog.location.custom_directory = read_window_text(self.loc_edit).trim().to_string();
        let _ = EnableWindow(self.loc_edit, custom);
        let _ = EnableWindow(self.btn_loc_browse, custom);
    }

    unsafe fn sync_custom_domains_from_edit(&mut self) {
        let raw = read_window_text(self.domains_edit);
        self.catalog.custom_lanzou_domains = parse_lanzou_domains_text(&raw);
    }

    unsafe fn set_status_hint(&mut self, hint: &str) {
        self.shell.relocalize(
            &crate::tr!("自定义镜像与软件总控制台"),
            &crate::tr!("自定义镜像与软件总控制台"),
            hint,
            &crate::tr!("保存全部配置"),
        );
    }

    unsafe fn refresh_cat_list(&mut self) {
        self.list_update_guard.set(true);
        let _ = SendMessageW(self.cat_list, LVM_DELETEALLITEMS, WPARAM(0), LPARAM(0));
        let _ = SendMessageW(self.sw_cat_combo, CB_RESETCONTENT, WPARAM(0), LPARAM(0));
        if self.selected_cat >= self.catalog.software_categories.len() {
            self.selected_cat = self.catalog.software_categories.len().saturating_sub(1);
        }
        for (idx, cat) in self.catalog.software_categories.iter().enumerate() {
            let title = format!("{} ({})", cat.name, cat.items.len());
            insert_row(self.cat_list, idx as i32, &title);
            let mut combo_text = wide(&cat.name);
            let _ = SendMessageW(
                self.sw_cat_combo,
                CB_ADDSTRING,
                WPARAM(0),
                LPARAM(combo_text.as_mut_ptr() as isize),
            );
        }
        if !self.catalog.software_categories.is_empty() {
            select_list_row(self.cat_list, self.selected_cat as i32);
            let _ = SendMessageW(
                self.sw_cat_combo,
                CB_SETCURSEL,
                WPARAM(self.selected_cat),
                LPARAM(0),
            );
            set_window_text(
                self.cat_name_edit,
                &self.catalog.software_categories[self.selected_cat].name,
            );
        } else {
            set_window_text(self.cat_name_edit, "");
        }
        self.list_update_guard.set(false);
    }

    unsafe fn refresh_sw_list(&mut self) {
        self.list_update_guard.set(true);
        let _ = SendMessageW(self.sw_list, LVM_DELETEALLITEMS, WPARAM(0), LPARAM(0));
        let query = read_window_text(self.sw_search_edit);
        let items = self
            .catalog
            .software_categories
            .get(self.selected_cat)
            .map(|c| c.items.as_slice())
            .unwrap_or(&[]);
        self.visible_sw_indices = filter_software_indices(items, &query);
        for (row_idx, &actual_idx) in self.visible_sw_indices.iter().enumerate() {
            let entry = &items[actual_idx];
            insert_row(self.sw_list, row_idx as i32, &entry.name);
            let code_label = if entry.extraction_code.trim().is_empty() {
                "免密"
            } else {
                entry.extraction_code.trim()
            };
            set_subitem(self.sw_list, row_idx as i32, 1, code_label);
        }
        if let Some(actual) = self.selected_sw {
            if let Some(pos) = self.visible_sw_indices.iter().position(|&i| i == actual) {
                select_list_row(self.sw_list, pos as i32);
            } else {
                self.selected_sw = None;
            }
        }
        self.list_update_guard.set(false);
    }

    unsafe fn sync_sw_editor_from_selection(&self) {
        let _ = SendMessageW(
            self.sw_cat_combo,
            CB_SETCURSEL,
            WPARAM(self.selected_cat),
            LPARAM(0),
        );
        let entry = self
            .catalog
            .software_categories
            .get(self.selected_cat)
            .and_then(|c| self.selected_sw.and_then(|i| c.items.get(i)));
        if let Some(item) = entry {
            set_window_text(self.sw_name_edit, &item.name);
            set_window_text(self.sw_url_edit, &item.url);
            set_window_text(self.sw_code_edit, &item.extraction_code);
        } else {
            set_window_text(self.sw_name_edit, "");
            set_window_text(self.sw_url_edit, "");
            set_window_text(self.sw_code_edit, "");
        }
    }

    unsafe fn refresh_sys_list(&mut self) {
        self.list_update_guard.set(true);
        let _ = SendMessageW(self.sys_list, LVM_DELETEALLITEMS, WPARAM(0), LPARAM(0));
        let query = read_window_text(self.sys_search_edit);
        self.visible_sys_indices = filter_system_indices(&self.catalog.custom_systems, &query);
        for (row_idx, &actual_idx) in self.visible_sys_indices.iter().enumerate() {
            let sys = &self.catalog.custom_systems[actual_idx];
            insert_row(self.sys_list, row_idx as i32, &sys.display_name);
            let tag = if sys.os_tag.trim().is_empty() {
                if sys.is_win11() {
                    "Win11"
                } else {
                    "Win10"
                }
            } else {
                sys.os_tag.as_str()
            };
            set_subitem(self.sys_list, row_idx as i32, 1, tag);
        }
        if let Some(actual) = self.selected_sys {
            if let Some(pos) = self.visible_sys_indices.iter().position(|&i| i == actual) {
                select_list_row(self.sys_list, pos as i32);
            } else {
                self.selected_sys = None;
            }
        }
        self.list_update_guard.set(false);
    }

    unsafe fn sync_sys_editor_from_selection(&self) {
        if let Some(sys) = self
            .selected_sys
            .and_then(|i| self.catalog.custom_systems.get(i))
        {
            set_window_text(self.sys_name_edit, &sys.display_name);
            set_window_text(self.sys_tag_edit, &sys.os_tag);
            set_window_text(self.sys_url_edit, &sys.download_url);
            set_window_text(self.sys_code_edit, &sys.extraction_code);
            set_window_text(self.sys_filename_edit, &sys.filename);
            set_window_text(self.sys_sha256_edit, &sys.sha256);
        } else {
            set_window_text(self.sys_name_edit, "");
            set_window_text(self.sys_tag_edit, "Win11");
            set_window_text(self.sys_url_edit, "");
            set_window_text(self.sys_code_edit, "");
            set_window_text(self.sys_filename_edit, "");
            set_window_text(self.sys_sha256_edit, "");
        }
    }

    pub unsafe fn handle_list_selection_changed(&mut self, list_hwnd: HWND) {
        if self.list_update_guard.get() {
            return;
        }
        let row = selected_list_row(list_hwnd);
        if list_hwnd == self.cat_list {
            if let Some(cat_idx) = row {
                if cat_idx < self.catalog.software_categories.len() && cat_idx != self.selected_cat
                {
                    self.selected_cat = cat_idx;
                    self.selected_sw = None;
                    set_window_text(
                        self.cat_name_edit,
                        &self.catalog.software_categories[cat_idx].name,
                    );
                    self.refresh_sw_list();
                    self.sync_sw_editor_from_selection();
                }
            }
        } else if list_hwnd == self.sw_list {
            self.selected_sw = row.and_then(|r| self.visible_sw_indices.get(r).copied());
            self.sync_sw_editor_from_selection();
        } else if list_hwnd == self.sys_list {
            self.selected_sys = row.and_then(|r| self.visible_sys_indices.get(r).copied());
            self.sync_sys_editor_from_selection();
        }
    }

    pub unsafe fn handle_command(&mut self, _owner: HWND, command_id: u16, notification: u16) {
        if notification == EN_CHANGE as u16 {
            match command_id {
                ID_SW_SEARCH_EDIT => {
                    self.refresh_sw_list();
                    self.sync_sw_editor_from_selection();
                }
                ID_SYS_SEARCH_EDIT => {
                    self.refresh_sys_list();
                    self.sync_sys_editor_from_selection();
                }
                ID_SET_LOC_EDIT => {
                    self.catalog.location.custom_directory =
                        read_window_text(self.loc_edit).trim().to_string();
                }
                ID_SET_LANZOU_DOMAINS_EDIT => {
                    self.sync_custom_domains_from_edit();
                }
                _ => {}
            }
            return;
        }

        if notification != BN_CLICKED as u16 && notification != CBN_SELCHANGE as u16 {
            return;
        }

        match command_id {
            ID_MGR_TAB_SW => self.switch_tab(ConsoleTab::SoftwareCatalog),
            ID_MGR_TAB_SYS => self.switch_tab(ConsoleTab::CustomSystems),
            ID_MGR_TAB_SETTINGS => self.switch_tab(ConsoleTab::SettingsAndPassword),

            // 分类 CRUD 与排序
            ID_CAT_ADD => {
                let name = read_window_text(self.cat_name_edit).trim().to_string();
                let final_name = if name.is_empty() {
                    format!("自定义分类 {}", self.catalog.software_categories.len() + 1)
                } else {
                    name
                };
                if self
                    .catalog
                    .software_categories
                    .iter()
                    .any(|c| c.name.eq_ignore_ascii_case(&final_name))
                {
                    self.set_status_hint(&crate::tr!("已存在同名分类“{}”。", final_name));
                    return;
                }
                self.catalog
                    .software_categories
                    .push(ManagedSoftwareCategory {
                        id: String::new(),
                        name: final_name.clone(),
                        description: String::new(),
                        items: Vec::new(),
                    });
                self.catalog.normalize();
                self.selected_cat = self.catalog.software_categories.len() - 1;
                self.selected_sw = None;
                self.refresh_cat_list();
                self.refresh_sw_list();
                self.sync_sw_editor_from_selection();
                self.set_status_hint(&crate::tr!("已新增分类“{}”。", final_name));
            }
            ID_CAT_RENAME => {
                let new_name = read_window_text(self.cat_name_edit).trim().to_string();
                if new_name.is_empty() {
                    self.set_status_hint(&crate::tr!("请输入新的分类名称。"));
                    return;
                }
                if self
                    .catalog
                    .software_categories
                    .iter()
                    .enumerate()
                    .any(|(i, c)| i != self.selected_cat && c.name.eq_ignore_ascii_case(&new_name))
                {
                    self.set_status_hint(&crate::tr!("已有其他同名分类“{}”。", new_name));
                    return;
                }
                if let Some(cat) = self.catalog.software_categories.get_mut(self.selected_cat) {
                    cat.name = new_name.clone();
                    for item in &mut cat.items {
                        item.category = new_name.clone();
                    }
                    self.refresh_cat_list();
                    self.set_status_hint(&crate::tr!("分类已重命名为“{}”。", new_name));
                }
            }
            ID_CAT_DELETE => {
                if self.catalog.software_categories.len() <= 1 {
                    self.set_status_hint(&crate::tr!("至少需保留 1 个软件分类。"));
                    return;
                }
                if self.selected_cat < self.catalog.software_categories.len() {
                    let removed = self.catalog.software_categories.remove(self.selected_cat);
                    self.selected_cat = self
                        .selected_cat
                        .min(self.catalog.software_categories.len().saturating_sub(1));
                    self.selected_sw = None;
                    self.refresh_cat_list();
                    self.refresh_sw_list();
                    self.sync_sw_editor_from_selection();
                    self.set_status_hint(&crate::tr!("已删除分类“{}”。", removed.name));
                }
            }
            ID_CAT_UP => {
                if self.selected_cat > 0
                    && self.selected_cat < self.catalog.software_categories.len()
                {
                    self.catalog
                        .software_categories
                        .swap(self.selected_cat, self.selected_cat - 1);
                    self.selected_cat -= 1;
                    self.refresh_cat_list();
                }
            }
            ID_CAT_DOWN => {
                if self.selected_cat + 1 < self.catalog.software_categories.len() {
                    self.catalog
                        .software_categories
                        .swap(self.selected_cat, self.selected_cat + 1);
                    self.selected_cat += 1;
                    self.refresh_cat_list();
                }
            }

            // 软件列表操作
            ID_SW_NEW => {
                self.batch_mode = false;
                self.selected_sw = None;
                self.update_visibility();
                self.sync_sw_editor_from_selection();
                let _ = SetFocus(self.sw_name_edit);
                self.set_status_hint(&crate::tr!(
                    "请在右侧填写软件名称、链接与可选提取码，再点“保存当前软件”。"
                ));
            }
            ID_SW_DELETE => {
                if let (Some(idx), Some(cat)) = (
                    self.selected_sw,
                    self.catalog.software_categories.get_mut(self.selected_cat),
                ) {
                    if idx < cat.items.len() {
                        let removed = cat.items.remove(idx);
                        self.selected_sw = None;
                        self.refresh_cat_list();
                        self.refresh_sw_list();
                        self.sync_sw_editor_from_selection();
                        self.set_status_hint(&crate::tr!("已删除软件“{}”。", removed.name));
                    }
                }
            }
            ID_SW_UP => {
                if let (Some(idx), Some(cat)) = (
                    self.selected_sw,
                    self.catalog.software_categories.get_mut(self.selected_cat),
                ) {
                    if idx > 0 && idx < cat.items.len() {
                        cat.items.swap(idx, idx - 1);
                        self.selected_sw = Some(idx - 1);
                        self.refresh_sw_list();
                    }
                }
            }
            ID_SW_DOWN => {
                if let (Some(idx), Some(cat)) = (
                    self.selected_sw,
                    self.catalog.software_categories.get_mut(self.selected_cat),
                ) {
                    if idx + 1 < cat.items.len() {
                        cat.items.swap(idx, idx + 1);
                        self.selected_sw = Some(idx + 1);
                        self.refresh_sw_list();
                    }
                }
            }
            ID_SW_TOGGLE_BATCH => {
                self.batch_mode = !self.batch_mode;
                self.update_visibility();
                self.layout();
            }
            ID_SW_CANCEL_BATCH => {
                self.batch_mode = false;
                self.update_visibility();
                self.layout();
            }
            ID_SW_TEST_LINK => {
                self.start_async_link_test(AsyncTarget::SoftwareLink);
            }
            ID_SW_SAVE_ITEM => {
                self.save_current_software_item();
            }
            ID_SW_FETCH_FOLDER => {
                self.start_async_fetch_folder();
            }
            ID_SW_CONFIRM_BATCH => {
                self.confirm_batch_import();
            }

            // Tab 2: 自定义系统镜像操作
            ID_SYS_NEW => {
                self.selected_sys = None;
                self.sync_sys_editor_from_selection();
                let _ = SetFocus(self.sys_name_edit);
                self.set_status_hint(&crate::tr!(
                    "请填写自定义系统镜像信息后点击“保存当前镜像”。"
                ));
            }
            ID_SYS_DELETE => {
                if let Some(idx) = self.selected_sys {
                    if idx < self.catalog.custom_systems.len() {
                        let removed = self.catalog.custom_systems.remove(idx);
                        self.selected_sys = None;
                        self.refresh_sys_list();
                        self.sync_sys_editor_from_selection();
                        self.set_status_hint(&crate::tr!("已删除镜像“{}”。", removed.display_name));
                    }
                }
            }
            ID_SYS_UP => {
                if let Some(idx) = self.selected_sys {
                    if idx > 0 && idx < self.catalog.custom_systems.len() {
                        self.catalog.custom_systems.swap(idx, idx - 1);
                        self.selected_sys = Some(idx - 1);
                        self.refresh_sys_list();
                    }
                }
            }
            ID_SYS_DOWN => {
                if let Some(idx) = self.selected_sys {
                    if idx + 1 < self.catalog.custom_systems.len() {
                        self.catalog.custom_systems.swap(idx, idx + 1);
                        self.selected_sys = Some(idx + 1);
                        self.refresh_sys_list();
                    }
                }
            }
            ID_SYS_TEST_LINK => {
                self.start_async_link_test(AsyncTarget::SystemLink);
            }
            ID_SYS_SAVE_ITEM => {
                self.save_current_system_item();
            }

            // Tab 3: 目录策略与管理员密码修改
            ID_SET_LOC_D | ID_SET_LOC_C | ID_SET_LOC_CUSTOM => {
                self.sync_location_enablement();
            }
            ID_SET_LOC_BROWSE => {
                if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                    set_window_text(self.loc_edit, &folder.to_string_lossy());
                    set_check(self.loc_d, false);
                    set_check(self.loc_c, false);
                    set_check(self.loc_custom, true);
                    self.sync_location_enablement();
                }
                self.shell.show_modeless();
            }
            ID_SET_OPEN_LOCAL_DIR => {
                if let Ok(root) = ensure_executable_custom_apps_dirs() {
                    let target = wide(&root);
                    let _ = ShellExecuteW(
                        None,
                        w!("open"),
                        PCWSTR(target.as_ptr()),
                        PCWSTR::null(),
                        PCWSTR::null(),
                        SW_SHOWNORMAL,
                    );
                }
            }
            ID_SET_OPEN_CATALOG_DIR => {
                let bin_dir = crate::utils::path::get_bin_dir();
                let target = wide(&bin_dir);
                let _ = ShellExecuteW(
                    None,
                    w!("open"),
                    PCWSTR(target.as_ptr()),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    SW_SHOWNORMAL,
                );
            }
            ID_SET_EXPORT_CATALOG => {
                self.sync_custom_domains_from_edit();
                self.sync_location_enablement();
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("custom_catalog.dat")
                    .add_filter(crate::tr!("加密配置库"), &["dat"])
                    .save_file()
                {
                    match save_master_catalog_at(&path, &self.catalog) {
                        Ok(()) => self.set_status_hint(&crate::tr!(
                            "已导出加密配置备份至：{}",
                            path.to_string_lossy()
                        )),
                        Err(err) => self.set_status_hint(&crate::tr!("导出配置备份失败：{}", err)),
                    }
                }
                self.shell.show_modeless();
            }
            ID_SET_IMPORT_CATALOG => {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter(crate::tr!("加密配置库"), &["dat"])
                    .pick_file()
                {
                    let loaded_res = std::fs::read(&path)
                        .map_err(anyhow::Error::from)
                        .and_then(|bytes| lr_core::admin_vault::decrypt_catalog_payload(&bytes))
                        .and_then(|plain| {
                            Ok(serde_json::from_slice::<CustomMasterCatalog>(&plain)?)
                        });
                    match loaded_res {
                        Ok(mut imported) => {
                            imported.normalize();
                            self.catalog = imported;
                            self.selected_cat = 0;
                            self.selected_sw = None;
                            self.selected_sys = None;
                            set_window_text(
                                self.domains_edit,
                                &self.catalog.custom_lanzou_domains.join("\r\n"),
                            );
                            self.init_location_controls();
                            self.refresh_cat_list();
                            self.refresh_sw_list();
                            self.refresh_sys_list();
                            self.sync_sw_editor_from_selection();
                            self.sync_sys_editor_from_selection();
                            self.set_status_hint(&crate::tr!(
                                "已加载配置备份（含 {} 个镜像、{} 个分类），请点击右下角“保存全部配置”落盘生效。",
                                self.catalog.custom_systems.len(),
                                self.catalog.software_categories.len()
                            ));
                        }
                        Err(err) => {
                            self.set_status_hint(&crate::tr!("读取加密配置备份失败：{}", err));
                        }
                    }
                }
                self.shell.show_modeless();
            }
            ID_SET_CHANGE_PWD_BTN => {
                let old = read_window_text(self.old_pwd_edit);
                let new_pwd = read_window_text(self.new_pwd_edit);
                let confirm = read_window_text(self.confirm_pwd_edit);
                if new_pwd != confirm {
                    self.set_status_hint(&crate::tr!("两次输入的新管理员密码不一致。"));
                    return;
                }
                match update_master_catalog_password(&mut self.catalog, &old, &new_pwd) {
                    Ok(()) => {
                        set_window_text(self.old_pwd_edit, "");
                        set_window_text(self.new_pwd_edit, "");
                        set_window_text(self.confirm_pwd_edit, "");
                        self.set_status_hint(&crate::tr!(
                            "管理员密码已更新，请点击右下角“保存全部配置”使其生效。"
                        ));
                    }
                    Err(error) => {
                        self.set_status_hint(&crate::tr!("修改管理员密码失败：{}", error));
                    }
                }
            }
            _ => {}
        }
    }

    unsafe fn switch_tab(&mut self, tab: ConsoleTab) {
        if self.active_tab == tab {
            return;
        }
        self.active_tab = tab;
        self.update_tab_titles();
        self.update_visibility();
        self.layout();
    }

    unsafe fn update_tab_titles(&self) {
        let t1 = if self.active_tab == ConsoleTab::SoftwareCatalog {
            crate::tr!("[当前] 软件分类与链接")
        } else {
            crate::tr!("软件分类与链接")
        };
        let t2 = if self.active_tab == ConsoleTab::CustomSystems {
            crate::tr!("[当前] 自定义系统镜像")
        } else {
            crate::tr!("自定义系统镜像")
        };
        let t3 = if self.active_tab == ConsoleTab::SettingsAndPassword {
            crate::tr!("[当前] 蓝奏域名与系统设置")
        } else {
            crate::tr!("蓝奏域名与系统设置")
        };
        set_window_text(self.tab_sw, &t1);
        set_window_text(self.tab_sys, &t2);
        set_window_text(self.tab_settings, &t3);
    }

    unsafe fn start_async_link_test(&mut self, target: AsyncTarget) {
        self.sync_custom_domains_from_edit();
        let (raw_url, raw_code, url_edit, code_edit) = match target {
            AsyncTarget::SoftwareLink => (
                read_window_text(self.sw_url_edit),
                read_window_text(self.sw_code_edit),
                self.sw_url_edit,
                self.sw_code_edit,
            ),
            AsyncTarget::SystemLink => (
                read_window_text(self.sys_url_edit),
                read_window_text(self.sys_code_edit),
                self.sys_url_edit,
                self.sys_code_edit,
            ),
        };
        let mut parsed_url = raw_url.trim().to_string();
        let mut parsed_code = raw_code.trim().to_string();
        if let Some(pasted) = parse_pasted_share_entry(&raw_url) {
            parsed_url = pasted.url;
            if parsed_code.is_empty() && !pasted.extraction_code.is_empty() {
                parsed_code = pasted.extraction_code;
                set_window_text(code_edit, &parsed_code);
            }
            set_window_text(url_edit, &parsed_url);
        }

        self.set_status_hint(&crate::tr!("正在检测链接连通性与蓝奏可用域名..."));
        let custom_domains = self.catalog.custom_lanzou_domains.clone();
        let (tx, rx) = mpsc::channel();
        self.async_rx = Some(rx);
        std::thread::spawn(move || {
            let outcome = probe_software_link(&parsed_url, &parsed_code, &custom_domains);
            let mut resolved_name = None;
            if outcome.health == SoftwareLinkHealth::Valid
                && is_lanzou_url(&outcome.effective_url)
                && !is_lanzou_folder_url(&outcome.effective_url)
            {
                if let Ok(info) = crate::download::lanzou::resolve_lanzou_share(
                    &outcome.effective_url,
                    &parsed_code,
                ) {
                    resolved_name = Some(info.filename);
                }
            }
            let ok = outcome.health != SoftwareLinkHealth::Invalid;
            let message = match outcome.health {
                SoftwareLinkHealth::Valid => {
                    format!("检测有效：{} -> {}", outcome.detail, outcome.effective_url)
                }
                SoftwareLinkHealth::Warning => {
                    format!("{}（点击打开可用浏览器访问）", outcome.detail)
                }
                SoftwareLinkHealth::Invalid | SoftwareLinkHealth::Checking => outcome.detail,
            };
            let _ = tx.send(SwmAsyncResult::TestLink {
                target,
                ok,
                message,
                resolved_name,
                effective_url: (outcome.health == SoftwareLinkHealth::Valid)
                    .then_some(outcome.effective_url),
            });
        });
    }

    unsafe fn start_async_fetch_folder(&mut self) {
        let raw_url = read_window_text(self.batch_folder_url);
        let raw_code = read_window_text(self.batch_folder_code);
        let mut folder_url = raw_url.trim().to_string();
        let mut folder_code = raw_code.trim().to_string();
        if let Some(pasted) = parse_pasted_share_entry(&raw_url) {
            folder_url = pasted.url;
            if folder_code.is_empty() && !pasted.extraction_code.is_empty() {
                folder_code = pasted.extraction_code;
                set_window_text(self.batch_folder_code, &folder_code);
            }
            set_window_text(self.batch_folder_url, &folder_url);
        }
        if !is_lanzou_folder_url(&folder_url) && !is_lanzou_url(&folder_url) {
            self.set_status_hint(&crate::tr!("请输入有效的蓝奏云分享目录链接。"));
            return;
        }
        self.set_status_hint(&crate::tr!("正在读取蓝奏云文件夹列表..."));
        let (tx, rx) = mpsc::channel();
        self.async_rx = Some(rx);
        let code_copy = folder_code.clone();
        std::thread::spawn(move || {
            let res =
                crate::download::lanzou::resolve_lanzou_folder_items(&folder_url, &folder_code)
                    .map_err(|e| format!("{e}"));
            let _ = tx.send(SwmAsyncResult::FetchFolder {
                result: res,
                extraction_code: code_copy,
            });
        });
    }

    unsafe fn save_current_software_item(&mut self) {
        let name = read_window_text(self.sw_name_edit).trim().to_string();
        let raw_url = read_window_text(self.sw_url_edit);
        let mut source = raw_url.trim().to_string();
        let mut code = read_window_text(self.sw_code_edit).trim().to_string();
        if let Some(pasted) = parse_pasted_share_entry(&raw_url) {
            source = pasted.url;
            if code.is_empty() {
                code = pasted.extraction_code;
            }
        }
        if name.is_empty() || source.is_empty() {
            self.set_status_hint(&crate::tr!("软件名称和链接均不能为空。"));
            return;
        }
        if validate_download_url(&source, true).is_err() {
            self.set_status_hint(&crate::tr!("链接必须以 http:// 或 https:// 开头。"));
            return;
        }
        let target_cat = {
            let sel = SendMessageW(self.sw_cat_combo, CB_GETCURSEL, WPARAM(0), LPARAM(0)).0;
            usize::try_from(sel)
                .ok()
                .filter(|&i| i < self.catalog.software_categories.len())
                .unwrap_or(self.selected_cat)
        };
        let cat_name = self.catalog.software_categories[target_cat].name.clone();

        let existing = self
            .selected_sw
            .and_then(|i| {
                self.catalog
                    .software_categories
                    .get(self.selected_cat)
                    .and_then(|c| c.items.get(i))
            })
            .cloned();

        let entry = UserSoftwareEntry {
            id: existing.as_ref().map(|e| e.id.clone()).unwrap_or_default(),
            name: name.clone(),
            category: cat_name,
            url: source,
            extraction_code: code,
            deploy_kind: CustomDeployKind::SmartAuto,
            custom_silent_args: String::new(),
            shortcut_target_rel: String::new(),
            create_desktop_shortcut: true,
            create_start_menu_shortcut: false,
            file_size_hint: String::new(),
        };

        if let Some(old_idx) = self.selected_sw {
            if target_cat == self.selected_cat {
                if let Some(cat) = self.catalog.software_categories.get_mut(self.selected_cat) {
                    if old_idx < cat.items.len() {
                        cat.items[old_idx] = entry;
                    }
                }
            } else {
                if let Some(old_cat) = self.catalog.software_categories.get_mut(self.selected_cat) {
                    if old_idx < old_cat.items.len() {
                        old_cat.items.remove(old_idx);
                    }
                }
                self.catalog.software_categories[target_cat]
                    .items
                    .push(entry);
                self.selected_cat = target_cat;
                self.selected_sw =
                    Some(self.catalog.software_categories[target_cat].items.len() - 1);
            }
        } else {
            self.catalog.software_categories[target_cat]
                .items
                .push(entry);
            self.selected_cat = target_cat;
            self.selected_sw = Some(self.catalog.software_categories[target_cat].items.len() - 1);
        }
        self.catalog.normalize();
        self.refresh_cat_list();
        self.refresh_sw_list();
        self.set_status_hint(&crate::tr!(
            "已保存软件“{}”（请点右下角“保存全部配置”落盘）。",
            name
        ));
    }

    unsafe fn confirm_batch_import(&mut self) {
        let text = read_window_text(self.batch_text);
        let parsed = parse_batch_share_entries(&text);
        if parsed.is_empty() {
            self.set_status_hint(&crate::tr!("未在文本框中识别到有效链接。"));
            return;
        }
        let Some(cat) = self.catalog.software_categories.get_mut(self.selected_cat) else {
            return;
        };
        let cat_name = cat.name.clone();
        let mut added = 0usize;
        for (idx, item) in parsed.into_iter().enumerate() {
            let name = if item.name.trim().is_empty() {
                format!("软件条目 {}", cat.items.len() + idx + 1)
            } else {
                item.name.trim().to_string()
            };
            cat.items.push(UserSoftwareEntry {
                id: String::new(),
                name,
                category: cat_name.clone(),
                url: item.url,
                extraction_code: item.extraction_code,
                deploy_kind: CustomDeployKind::SmartAuto,
                custom_silent_args: String::new(),
                shortcut_target_rel: String::new(),
                create_desktop_shortcut: true,
                create_start_menu_shortcut: false,
                file_size_hint: String::new(),
            });
            added += 1;
        }
        self.catalog.normalize();
        self.batch_mode = false;
        self.refresh_cat_list();
        self.refresh_sw_list();
        self.update_visibility();
        self.layout();
        self.set_status_hint(&crate::tr!(
            "已批量导入 {} 个软件到分类“{}”。",
            added,
            cat_name
        ));
    }

    unsafe fn save_current_system_item(&mut self) {
        let display_name = read_window_text(self.sys_name_edit).trim().to_string();
        let os_tag = read_window_text(self.sys_tag_edit).trim().to_string();
        let raw_url = read_window_text(self.sys_url_edit);
        let mut url = raw_url.trim().to_string();
        let mut code = read_window_text(self.sys_code_edit).trim().to_string();
        if let Some(pasted) = parse_pasted_share_entry(&raw_url) {
            url = pasted.url;
            if code.is_empty() {
                code = pasted.extraction_code;
            }
        }
        let filename = read_window_text(self.sys_filename_edit).trim().to_string();
        let sha256 = read_window_text(self.sys_sha256_edit)
            .trim()
            .to_ascii_lowercase();
        if display_name.is_empty() || url.is_empty() {
            self.set_status_hint(&crate::tr!("镜像名称与下载链接不能为空。"));
            return;
        }
        if !sha256.is_empty()
            && (sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            self.set_status_hint(&crate::tr!(
                "SHA-256 格式无效（需为 64 位十六进制或留空）。"
            ));
            return;
        }
        let entry = CustomSystemImageEntry {
            id: self
                .selected_sys
                .and_then(|i| self.catalog.custom_systems.get(i))
                .map(|s| s.id.clone())
                .unwrap_or_default(),
            display_name: display_name.clone(),
            os_tag,
            download_url: url,
            extraction_code: code,
            filename,
            sha256,
            description: String::new(),
            enabled: true,
        };
        if let Some(idx) = self.selected_sys {
            if idx < self.catalog.custom_systems.len() {
                self.catalog.custom_systems[idx] = entry;
            }
        } else {
            self.catalog.custom_systems.push(entry);
            self.selected_sys = Some(self.catalog.custom_systems.len() - 1);
        }
        self.catalog.normalize();
        self.refresh_sys_list();
        self.set_status_hint(&crate::tr!("已保存自定义镜像“{}”。", display_name));
    }

    pub unsafe fn poll_async(&mut self) {
        let Some(rx) = &self.async_rx else {
            return;
        };
        let Ok(msg) = rx.try_recv() else {
            return;
        };
        self.async_rx = None;
        match msg {
            SwmAsyncResult::TestLink {
                target,
                ok,
                message,
                resolved_name,
                effective_url,
            } => {
                self.set_status_hint(&message);
                if ok {
                    if let Some(fname) = resolved_name {
                        match target {
                            AsyncTarget::SoftwareLink => {
                                if read_window_text(self.sw_name_edit).trim().is_empty() {
                                    let clean = std::path::Path::new(&fname)
                                        .file_stem()
                                        .and_then(|s| s.to_str())
                                        .unwrap_or(&fname);
                                    set_window_text(self.sw_name_edit, clean);
                                }
                            }
                            AsyncTarget::SystemLink => {
                                if read_window_text(self.sys_filename_edit).trim().is_empty() {
                                    set_window_text(self.sys_filename_edit, &fname);
                                }
                                if read_window_text(self.sys_name_edit).trim().is_empty() {
                                    let clean = std::path::Path::new(&fname)
                                        .file_stem()
                                        .and_then(|s| s.to_str())
                                        .unwrap_or(&fname);
                                    set_window_text(self.sys_name_edit, clean);
                                }
                            }
                        }
                    }
                    if let Some(new_url) = effective_url {
                        let url_edit = match target {
                            AsyncTarget::SoftwareLink => self.sw_url_edit,
                            AsyncTarget::SystemLink => self.sys_url_edit,
                        };
                        let cur = read_window_text(url_edit);
                        if !cur.trim().eq_ignore_ascii_case(new_url.trim()) && is_lanzou_url(&cur) {
                            set_window_text(url_edit, &new_url);
                        }
                    }
                }
            }
            SwmAsyncResult::FetchFolder {
                result,
                extraction_code,
            } => match result {
                Ok(items) if !items.is_empty() => {
                    let lines: Vec<String> = items
                        .iter()
                        .map(|it| {
                            if extraction_code.is_empty() {
                                format!("{}|{}", it.name, it.share_url)
                            } else {
                                format!("{}|{}|{}", it.name, it.share_url, extraction_code)
                            }
                        })
                        .collect();
                    set_window_text(self.batch_text, &lines.join("\r\n"));
                    self.set_status_hint(&crate::tr!(
                        "已读取 {} 个蓝奏文件，请点击“导入到当前分类”。",
                        items.len()
                    ));
                }
                Ok(_) => self.set_status_hint(&crate::tr!("该蓝奏文件夹内没有找到文件。")),
                Err(error) => self.set_status_hint(&crate::tr!("读取蓝奏文件夹失败：{}", error)),
            },
        }
    }

    pub unsafe fn take_intent(&mut self) -> Option<SoftwareManagerIntent> {
        match self.shell.take_result()? {
            DialogResult::Primary => {
                self.sync_location_enablement();
                self.sync_custom_domains_from_edit();
                if let Err(error) = self.catalog.location.validate() {
                    self.switch_tab(ConsoleTab::SettingsAndPassword);
                    self.set_status_hint(&crate::tr!("自定义安装路径无效：{}", error));
                    return None;
                }
                self.catalog.normalize();
                self.shell.hide_modeless();
                Some(SoftwareManagerIntent::Apply {
                    catalog: self.catalog.clone(),
                })
            }
            DialogResult::Secondary | DialogResult::Cancel => Some(SoftwareManagerIntent::Close),
        }
    }

    unsafe fn update_visibility(&self) {
        let is_sw = self.active_tab == ConsoleTab::SoftwareCatalog;
        let is_sys = self.active_tab == ConsoleTab::CustomSystems;
        let is_set = self.active_tab == ConsoleTab::SettingsAndPassword;

        for hwnd in [
            self.lbl_cat_title,
            self.cat_list,
            self.cat_name_edit,
            self.btn_cat_add,
            self.btn_cat_rename,
            self.btn_cat_delete,
            self.btn_cat_up,
            self.btn_cat_down,
            self.lbl_sw_search,
            self.sw_search_edit,
            self.sw_list,
            self.btn_sw_new,
            self.btn_sw_delete,
            self.btn_sw_up,
            self.btn_sw_down,
            self.btn_sw_batch,
        ] {
            let _ = ShowWindow(hwnd, if is_sw { SW_SHOW } else { SW_HIDE });
        }

        let show_single = is_sw && !self.batch_mode;
        let show_batch = is_sw && self.batch_mode;
        for hwnd in [
            self.lbl_sw_name,
            self.sw_name_edit,
            self.lbl_sw_cat,
            self.sw_cat_combo,
            self.lbl_sw_url,
            self.sw_url_edit,
            self.btn_sw_test_link,
            self.lbl_sw_code,
            self.sw_code_edit,
            self.lbl_sw_mode_hint,
            self.btn_sw_save_item,
        ] {
            let _ = ShowWindow(hwnd, if show_single { SW_SHOW } else { SW_HIDE });
        }
        for hwnd in [
            self.lbl_batch_folder,
            self.batch_folder_url,
            self.lbl_batch_code,
            self.batch_folder_code,
            self.btn_fetch_folder,
            self.lbl_batch_hint,
            self.batch_text,
            self.btn_confirm_batch,
            self.btn_cancel_batch,
        ] {
            let _ = ShowWindow(hwnd, if show_batch { SW_SHOW } else { SW_HIDE });
        }

        for hwnd in [
            self.lbl_sys_search,
            self.sys_search_edit,
            self.sys_list,
            self.btn_sys_new,
            self.btn_sys_delete,
            self.btn_sys_up,
            self.btn_sys_down,
            self.lbl_sys_name,
            self.sys_name_edit,
            self.lbl_sys_tag,
            self.sys_tag_edit,
            self.lbl_sys_url,
            self.sys_url_edit,
            self.btn_sys_test_link,
            self.lbl_sys_code,
            self.sys_code_edit,
            self.btn_sys_save_item,
        ] {
            let _ = ShowWindow(hwnd, if is_sys { SW_SHOW } else { SW_HIDE });
        }
        // 自定义系统统一采用网页/分享链接直达模式，隐藏文件名与 SHA-256 字段。
        for hwnd in [
            self.lbl_sys_filename,
            self.sys_filename_edit,
            self.lbl_sys_sha256,
            self.sys_sha256_edit,
        ] {
            let _ = ShowWindow(hwnd, SW_HIDE);
        }

        for hwnd in [
            self.lbl_domains_title,
            self.domains_edit,
            self.lbl_loc_title,
            self.loc_d,
            self.loc_c,
            self.loc_custom,
            self.loc_edit,
            self.btn_loc_browse,
            self.btn_open_local_dir,
            self.btn_open_catalog_dir,
            self.btn_export_catalog,
            self.btn_import_catalog,
            self.lbl_pwd_title,
            self.lbl_old_pwd,
            self.old_pwd_edit,
            self.lbl_new_pwd,
            self.new_pwd_edit,
            self.lbl_confirm_pwd,
            self.confirm_pwd_edit,
            self.btn_change_pwd,
        ] {
            let _ = ShowWindow(hwnd, if is_set { SW_SHOW } else { SW_HIDE });
        }
    }

    pub unsafe fn layout(&self) {
        let dpi = GetDpiForWindow(self.shell.hwnd()).max(96);
        let m = LayoutMetrics::for_dpi(dpi);
        let mut rect = RECT::default();
        let _ = GetClientRect(self.shell.content(), &mut rect);
        let width = rect.right.max(0);
        let height = rect.bottom.max(0);
        let gap = scale(8, dpi);
        let btn_h = m.button_height;
        let field_h = m.field_height.max(scale(26, dpi));

        // 顶部三标签栏
        let tab_w = ((width - gap * 2) / 3).max(80);
        let _ = MoveWindow(self.tab_sw, 0, 0, tab_w, btn_h, true);
        let _ = MoveWindow(self.tab_sys, tab_w + gap, 0, tab_w, btn_h, true);
        let _ = MoveWindow(self.tab_settings, (tab_w + gap) * 2, 0, tab_w, btn_h, true);

        let body_y = btn_h + gap;
        let body_h = (height - body_y).max(200);

        match self.active_tab {
            ConsoleTab::SoftwareCatalog => {
                // 三列：左(分类 ~195)、中(软件列表 ~260)、右(极简编辑区)
                let cat_w = scale(195, dpi);
                let sw_w = scale(260, dpi);
                let edit_x = cat_w + gap + sw_w + gap;
                let edit_w = (width - edit_x).max(200);

                // 左列分类
                let _ = MoveWindow(self.lbl_cat_title, 0, body_y, cat_w, scale(20, dpi), true);
                let cat_list_y = body_y + scale(22, dpi);
                let cat_list_h =
                    (body_h - scale(22, dpi) - field_h - gap - btn_h - gap - btn_h - gap).max(120);
                let _ = MoveWindow(self.cat_list, 0, cat_list_y, cat_w, cat_list_h, true);
                let _ = SendMessageW(
                    self.cat_list,
                    LVM_SETCOLUMNWIDTH,
                    WPARAM(0),
                    LPARAM((cat_w - scale(8, dpi)) as isize),
                );

                let cat_edit_y = cat_list_y + cat_list_h + gap;
                let _ = MoveWindow(self.cat_name_edit, 0, cat_edit_y, cat_w, field_h, true);
                let cat_btn1_y = cat_edit_y + field_h + gap;
                let bw3 = ((cat_w - gap * 2) / 3).max(40);
                let _ = MoveWindow(self.btn_cat_add, 0, cat_btn1_y, bw3, btn_h, true);
                let _ = MoveWindow(self.btn_cat_rename, bw3 + gap, cat_btn1_y, bw3, btn_h, true);
                let _ = MoveWindow(
                    self.btn_cat_delete,
                    (bw3 + gap) * 2,
                    cat_btn1_y,
                    bw3,
                    btn_h,
                    true,
                );
                let cat_btn2_y = cat_btn1_y + btn_h + gap;
                let bw2 = ((cat_w - gap) / 2).max(40);
                let _ = MoveWindow(self.btn_cat_up, 0, cat_btn2_y, bw2, btn_h, true);
                let _ = MoveWindow(self.btn_cat_down, bw2 + gap, cat_btn2_y, bw2, btn_h, true);

                // 中列筛选 + 软件列表
                let sw_x = cat_w + gap;
                let lbl_sw_w = scale(42, dpi);
                let _ = MoveWindow(
                    self.lbl_sw_search,
                    sw_x,
                    body_y + scale(3, dpi),
                    lbl_sw_w,
                    field_h,
                    true,
                );
                let _ = MoveWindow(
                    self.sw_search_edit,
                    sw_x + lbl_sw_w + scale(4, dpi),
                    body_y,
                    sw_w - lbl_sw_w - scale(4, dpi),
                    field_h,
                    true,
                );
                let sw_list_y = body_y + field_h + gap;
                let sw_list_h = (body_h - field_h - gap - btn_h - gap - btn_h - gap).max(120);
                let _ = MoveWindow(self.sw_list, sw_x, sw_list_y, sw_w, sw_list_h, true);
                let code_col = scale(70, dpi);
                let _ = SendMessageW(
                    self.sw_list,
                    LVM_SETCOLUMNWIDTH,
                    WPARAM(0),
                    LPARAM((sw_w - code_col - scale(8, dpi)).max(80) as isize),
                );
                let _ = SendMessageW(
                    self.sw_list,
                    LVM_SETCOLUMNWIDTH,
                    WPARAM(1),
                    LPARAM(code_col as isize),
                );

                let sw_btn1_y = sw_list_y + sw_list_h + gap;
                let sw_bw2 = ((sw_w - gap) / 2).max(50);
                let _ = MoveWindow(self.btn_sw_new, sw_x, sw_btn1_y, sw_bw2, btn_h, true);
                let _ = MoveWindow(
                    self.btn_sw_delete,
                    sw_x + sw_bw2 + gap,
                    sw_btn1_y,
                    sw_bw2,
                    btn_h,
                    true,
                );
                let sw_btn2_y = sw_btn1_y + btn_h + gap;
                let sw_bw3 = ((sw_w - gap * 2) / 3).max(50);
                let _ = MoveWindow(self.btn_sw_up, sw_x, sw_btn2_y, sw_bw3, btn_h, true);
                let _ = MoveWindow(
                    self.btn_sw_down,
                    sw_x + sw_bw3 + gap,
                    sw_btn2_y,
                    sw_bw3,
                    btn_h,
                    true,
                );
                let _ = MoveWindow(
                    self.btn_sw_batch,
                    sw_x + (sw_bw3 + gap) * 2,
                    sw_btn2_y,
                    sw_bw3,
                    btn_h,
                    true,
                );

                // 右列单条编辑区或批量导入
                let lbl_w = scale(98, dpi);
                let val_x = edit_x + lbl_w + scale(6, dpi);
                let val_w = (edit_w - lbl_w - scale(6, dpi)).max(120);
                let row_step = field_h + scale(12, dpi);

                if !self.batch_mode {
                    let mut y = body_y + scale(6, dpi);
                    let _ = MoveWindow(
                        self.lbl_sw_name,
                        edit_x,
                        y + scale(3, dpi),
                        lbl_w,
                        field_h,
                        true,
                    );
                    let _ = MoveWindow(self.sw_name_edit, val_x, y, val_w, field_h, true);
                    y += row_step;

                    let _ = MoveWindow(
                        self.lbl_sw_cat,
                        edit_x,
                        y + scale(3, dpi),
                        lbl_w,
                        field_h,
                        true,
                    );
                    let _ = MoveWindow(self.sw_cat_combo, val_x, y, val_w, scale(200, dpi), true);
                    y += row_step;

                    let test_w = scale(88, dpi);
                    let _ = MoveWindow(
                        self.lbl_sw_url,
                        edit_x,
                        y + scale(3, dpi),
                        lbl_w,
                        field_h,
                        true,
                    );
                    let _ = MoveWindow(
                        self.sw_url_edit,
                        val_x,
                        y,
                        (val_w - test_w - gap).max(80),
                        field_h,
                        true,
                    );
                    let _ = MoveWindow(
                        self.btn_sw_test_link,
                        val_x + (val_w - test_w).max(0),
                        y,
                        test_w,
                        field_h,
                        true,
                    );
                    y += row_step;

                    let _ = MoveWindow(
                        self.lbl_sw_code,
                        edit_x,
                        y + scale(3, dpi),
                        lbl_w,
                        field_h,
                        true,
                    );
                    let _ = MoveWindow(self.sw_code_edit, val_x, y, scale(140, dpi), field_h, true);
                    y += row_step;

                    let _ =
                        MoveWindow(self.lbl_sw_mode_hint, val_x, y, val_w, scale(44, dpi), true);
                    y += scale(52, dpi);

                    let _ = MoveWindow(
                        self.btn_sw_save_item,
                        val_x,
                        y,
                        scale(144, dpi),
                        btn_h,
                        true,
                    );
                } else {
                    let mut y = body_y;
                    let _ = MoveWindow(
                        self.lbl_batch_folder,
                        edit_x,
                        y + scale(3, dpi),
                        scale(110, dpi),
                        field_h,
                        true,
                    );
                    let _ = MoveWindow(
                        self.batch_folder_url,
                        edit_x + scale(114, dpi),
                        y,
                        (edit_w - scale(114, dpi)).max(120),
                        field_h,
                        true,
                    );
                    y += row_step;

                    let _ = MoveWindow(
                        self.lbl_batch_code,
                        edit_x,
                        y + scale(3, dpi),
                        scale(88, dpi),
                        field_h,
                        true,
                    );
                    let _ = MoveWindow(
                        self.batch_folder_code,
                        edit_x + scale(92, dpi),
                        y,
                        scale(96, dpi),
                        field_h,
                        true,
                    );
                    let _ = MoveWindow(
                        self.btn_fetch_folder,
                        edit_x + scale(196, dpi),
                        y,
                        scale(110, dpi),
                        field_h,
                        true,
                    );
                    y += row_step;

                    let _ =
                        MoveWindow(self.lbl_batch_hint, edit_x, y, edit_w, scale(20, dpi), true);
                    y += scale(24, dpi);
                    let memo_h = (height - y - btn_h - gap).max(120);
                    let _ = MoveWindow(self.batch_text, edit_x, y, edit_w, memo_h, true);
                    let btn_y = y + memo_h + gap;
                    let _ = MoveWindow(
                        self.btn_confirm_batch,
                        edit_x,
                        btn_y,
                        scale(140, dpi),
                        btn_h,
                        true,
                    );
                    let _ = MoveWindow(
                        self.btn_cancel_batch,
                        edit_x + scale(148, dpi),
                        btn_y,
                        scale(100, dpi),
                        btn_h,
                        true,
                    );
                }
            }
            ConsoleTab::CustomSystems => {
                let left_w = scale(320, dpi);
                let right_x = left_w + gap * 2;
                let right_w = (width - right_x).max(220);

                let lbl_s_w = scale(42, dpi);
                let _ = MoveWindow(
                    self.lbl_sys_search,
                    0,
                    body_y + scale(3, dpi),
                    lbl_s_w,
                    field_h,
                    true,
                );
                let _ = MoveWindow(
                    self.sys_search_edit,
                    lbl_s_w + scale(4, dpi),
                    body_y,
                    left_w - lbl_s_w - scale(4, dpi),
                    field_h,
                    true,
                );
                let list_y = body_y + field_h + gap;
                let list_h = (body_h - field_h - gap - btn_h - gap).max(140);
                let _ = MoveWindow(self.sys_list, 0, list_y, left_w, list_h, true);
                let tag_col = scale(75, dpi);
                let _ = SendMessageW(
                    self.sys_list,
                    LVM_SETCOLUMNWIDTH,
                    WPARAM(0),
                    LPARAM((left_w - tag_col - scale(8, dpi)).max(100) as isize),
                );
                let _ = SendMessageW(
                    self.sys_list,
                    LVM_SETCOLUMNWIDTH,
                    WPARAM(1),
                    LPARAM(tag_col as isize),
                );

                let btn_y = list_y + list_h + gap;
                let bw = ((left_w - gap * 3) / 4).max(60);
                let _ = MoveWindow(self.btn_sys_new, 0, btn_y, bw, btn_h, true);
                let _ = MoveWindow(self.btn_sys_delete, bw + gap, btn_y, bw, btn_h, true);
                let _ = MoveWindow(self.btn_sys_up, (bw + gap) * 2, btn_y, bw, btn_h, true);
                let _ = MoveWindow(self.btn_sys_down, (bw + gap) * 3, btn_y, bw, btn_h, true);

                let lbl_w = scale(96, dpi);
                let val_x = right_x + lbl_w + scale(6, dpi);
                let val_w = (right_w - lbl_w - scale(6, dpi)).max(140);
                let row_step = field_h + scale(12, dpi);
                let mut y = body_y;

                let _ = MoveWindow(
                    self.lbl_sys_name,
                    right_x,
                    y + scale(3, dpi),
                    lbl_w,
                    field_h,
                    true,
                );
                let _ = MoveWindow(self.sys_name_edit, val_x, y, val_w, field_h, true);
                y += row_step;

                let _ = MoveWindow(
                    self.lbl_sys_tag,
                    right_x,
                    y + scale(3, dpi),
                    lbl_w,
                    field_h,
                    true,
                );
                let _ = MoveWindow(self.sys_tag_edit, val_x, y, scale(150, dpi), field_h, true);
                y += row_step;

                let test_w = scale(92, dpi);
                let _ = MoveWindow(
                    self.lbl_sys_url,
                    right_x,
                    y + scale(3, dpi),
                    lbl_w,
                    field_h,
                    true,
                );
                let _ = MoveWindow(
                    self.sys_url_edit,
                    val_x,
                    y,
                    (val_w - test_w - gap).max(100),
                    field_h,
                    true,
                );
                let _ = MoveWindow(
                    self.btn_sys_test_link,
                    val_x + (val_w - test_w).max(0),
                    y,
                    test_w,
                    field_h,
                    true,
                );
                y += row_step;

                let _ = MoveWindow(
                    self.lbl_sys_code,
                    right_x,
                    y + scale(3, dpi),
                    lbl_w,
                    field_h,
                    true,
                );
                let _ = MoveWindow(self.sys_code_edit, val_x, y, scale(140, dpi), field_h, true);
                y += row_step + scale(8, dpi);

                let _ = MoveWindow(
                    self.btn_sys_save_item,
                    val_x,
                    y,
                    scale(140, dpi),
                    btn_h,
                    true,
                );
            }
            ConsoleTab::SettingsAndPassword => {
                let mut y = body_y + scale(4, dpi);
                let radio_h = scale(24, dpi);

                // 蓝奏备用域名池
                let _ = MoveWindow(self.lbl_domains_title, 0, y, width, scale(20, dpi), true);
                y += scale(24, dpi);
                let domains_h = scale(96, dpi);
                let _ = MoveWindow(
                    self.domains_edit,
                    scale(12, dpi),
                    y,
                    width - scale(12, dpi),
                    domains_h,
                    true,
                );
                y += domains_h + scale(14, dpi);

                // 本地 custom_apps 安装目录策略
                let _ = MoveWindow(self.lbl_loc_title, 0, y, width, scale(20, dpi), true);
                y += scale(24, dpi);
                let _ = MoveWindow(
                    self.loc_d,
                    scale(12, dpi),
                    y,
                    width - scale(12, dpi),
                    radio_h,
                    true,
                );
                y += radio_h + scale(4, dpi);
                let _ = MoveWindow(
                    self.loc_c,
                    scale(12, dpi),
                    y,
                    width - scale(12, dpi),
                    radio_h,
                    true,
                );
                y += radio_h + scale(6, dpi);

                let custom_radio_w = scale(120, dpi);
                let browse_w = scale(88, dpi);
                let _ = MoveWindow(
                    self.loc_custom,
                    scale(12, dpi),
                    y,
                    custom_radio_w,
                    field_h,
                    true,
                );
                let edit_x = scale(12, dpi) + custom_radio_w + gap;
                let edit_w = (width - edit_x - browse_w - gap).max(160);
                let _ = MoveWindow(self.loc_edit, edit_x, y, edit_w, field_h, true);
                let _ = MoveWindow(
                    self.btn_loc_browse,
                    edit_x + edit_w + gap,
                    y,
                    browse_w,
                    field_h,
                    true,
                );
                y += field_h + scale(10, dpi);
                let b_open_w = scale(180, dpi);
                let b_loc_w = scale(120, dpi);
                let b_io_w = scale(136, dpi);
                let mut bx = scale(12, dpi);
                let _ = MoveWindow(self.btn_open_local_dir, bx, y, b_open_w, btn_h, true);
                bx += b_open_w + gap;
                let _ = MoveWindow(self.btn_open_catalog_dir, bx, y, b_loc_w, btn_h, true);
                bx += b_loc_w + gap;
                let _ = MoveWindow(self.btn_export_catalog, bx, y, b_io_w, btn_h, true);
                bx += b_io_w + gap;
                let _ = MoveWindow(self.btn_import_catalog, bx, y, b_io_w, btn_h, true);

                // 管理员密码修改
                y += btn_h + scale(18, dpi);
                let _ = MoveWindow(self.lbl_pwd_title, 0, y, width, scale(20, dpi), true);
                y += scale(24, dpi);

                let lbl_w = scale(120, dpi);
                let pwd_w = scale(250, dpi);
                let _ = MoveWindow(
                    self.lbl_old_pwd,
                    scale(12, dpi),
                    y + scale(3, dpi),
                    lbl_w,
                    field_h,
                    true,
                );
                let _ = MoveWindow(
                    self.old_pwd_edit,
                    scale(12, dpi) + lbl_w + gap,
                    y,
                    pwd_w,
                    field_h,
                    true,
                );
                y += field_h + scale(8, dpi);

                let _ = MoveWindow(
                    self.lbl_new_pwd,
                    scale(12, dpi),
                    y + scale(3, dpi),
                    lbl_w,
                    field_h,
                    true,
                );
                let _ = MoveWindow(
                    self.new_pwd_edit,
                    scale(12, dpi) + lbl_w + gap,
                    y,
                    pwd_w,
                    field_h,
                    true,
                );
                y += field_h + scale(8, dpi);

                let _ = MoveWindow(
                    self.lbl_confirm_pwd,
                    scale(12, dpi),
                    y + scale(3, dpi),
                    lbl_w,
                    field_h,
                    true,
                );
                let _ = MoveWindow(
                    self.confirm_pwd_edit,
                    scale(12, dpi) + lbl_w + gap,
                    y,
                    pwd_w,
                    field_h,
                    true,
                );
                let _ = MoveWindow(
                    self.btn_change_pwd,
                    scale(12, dpi) + lbl_w + gap + pwd_w + gap,
                    y,
                    scale(136, dpi),
                    field_h,
                    true,
                );
            }
        }
    }

    unsafe fn apply_theme(&self) {
        let palette = Palette::system();
        for list in [self.cat_list, self.sw_list, self.sys_list] {
            let _ = apply_list_view_theme(list, palette);
        }
        for field in [
            self.cat_name_edit,
            self.sw_search_edit,
            self.sw_name_edit,
            self.sw_cat_combo,
            self.sw_url_edit,
            self.sw_code_edit,
            self.batch_folder_url,
            self.batch_folder_code,
            self.batch_text,
            self.sys_search_edit,
            self.sys_name_edit,
            self.sys_tag_edit,
            self.sys_url_edit,
            self.sys_code_edit,
            self.sys_filename_edit,
            self.sys_sha256_edit,
            self.domains_edit,
            self.loc_edit,
            self.old_pwd_edit,
            self.new_pwd_edit,
            self.confirm_pwd_edit,
        ] {
            apply_control_theme(field, palette, NativeControlKind::Field);
        }
        for control in [
            self.tab_sw,
            self.tab_sys,
            self.tab_settings,
            self.btn_cat_add,
            self.btn_cat_rename,
            self.btn_cat_delete,
            self.btn_cat_up,
            self.btn_cat_down,
            self.btn_sw_new,
            self.btn_sw_delete,
            self.btn_sw_up,
            self.btn_sw_down,
            self.btn_sw_batch,
            self.btn_sw_test_link,
            self.btn_sw_save_item,
            self.btn_fetch_folder,
            self.btn_confirm_batch,
            self.btn_cancel_batch,
            self.btn_sys_new,
            self.btn_sys_delete,
            self.btn_sys_up,
            self.btn_sys_down,
            self.btn_sys_test_link,
            self.btn_sys_save_item,
            self.loc_d,
            self.loc_c,
            self.loc_custom,
            self.btn_loc_browse,
            self.btn_open_local_dir,
            self.btn_open_catalog_dir,
            self.btn_export_catalog,
            self.btn_import_catalog,
            self.btn_change_pwd,
        ] {
            apply_control_theme(control, palette, NativeControlKind::General);
        }
    }
}

pub fn parse_lanzou_domains_text(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        for part in line.split(&[',', ';', '，', '；'][..]) {
            if let Some(norm) = normalize_mirror_domain_entry(part) {
                if !out.iter().any(|existing| existing == &norm) {
                    out.push(norm);
                }
            }
        }
    }
    out
}

pub fn filter_software_indices(items: &[UserSoftwareEntry], query: &str) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    items
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            q.is_empty()
                || entry.name.to_ascii_lowercase().contains(&q)
                || entry.url.to_ascii_lowercase().contains(&q)
        })
        .map(|(i, _)| i)
        .collect()
}

pub fn filter_system_indices(items: &[CustomSystemImageEntry], query: &str) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    items
        .iter()
        .enumerate()
        .filter(|(_, sys)| {
            q.is_empty()
                || sys.display_name.to_ascii_lowercase().contains(&q)
                || sys.os_tag.to_ascii_lowercase().contains(&q)
                || sys.download_url.to_ascii_lowercase().contains(&q)
        })
        .map(|(i, _)| i)
        .collect()
}

fn scale(value: i32, dpi: u32) -> i32 {
    value * dpi as i32 / 96
}

unsafe fn set_window_text(hwnd: HWND, value: &str) {
    let w = wide(value);
    let _ = SetWindowTextW(hwnd, PCWSTR(w.as_ptr()));
}

unsafe fn read_window_text(hwnd: HWND) -> String {
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; len as usize + 1];
    let copied = GetWindowTextW(hwnd, &mut buf);
    String::from_utf16_lossy(&buf[..copied.max(0) as usize])
}

unsafe fn set_check(hwnd: HWND, checked: bool) {
    let _ = SendMessageW(hwnd, BM_SETCHECK, WPARAM(usize::from(checked)), LPARAM(0));
}

unsafe fn get_check(hwnd: HWND) -> bool {
    SendMessageW(hwnd, BM_GETCHECK, WPARAM(0), LPARAM(0)).0 == 1
}

unsafe fn insert_column(list: HWND, index: i32, title: &str, width: i32) {
    let mut title_w = wide(title);
    let mut col = LVCOLUMNW {
        mask: LVCF_TEXT | LVCF_WIDTH,
        cx: width,
        pszText: PWSTR(title_w.as_mut_ptr()),
        ..Default::default()
    };
    let _ = SendMessageW(
        list,
        LVM_INSERTCOLUMNW,
        WPARAM(index as usize),
        LPARAM(&mut col as *mut _ as isize),
    );
}

unsafe fn insert_row(list: HWND, index: i32, text: &str) {
    let mut text_w = wide(text);
    let mut item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: index,
        iSubItem: 0,
        pszText: PWSTR(text_w.as_mut_ptr()),
        ..Default::default()
    };
    let _ = SendMessageW(
        list,
        LVM_INSERTITEMW,
        WPARAM(0),
        LPARAM(&mut item as *mut _ as isize),
    );
}

unsafe fn set_subitem(list: HWND, index: i32, subitem: i32, text: &str) {
    const LVM_SETITEMTEXTW: u32 = 0x1074;
    let mut text_w = wide(text);
    let mut item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: index,
        iSubItem: subitem,
        pszText: PWSTR(text_w.as_mut_ptr()),
        ..Default::default()
    };
    let _ = SendMessageW(
        list,
        LVM_SETITEMTEXTW,
        WPARAM(index as usize),
        LPARAM(&mut item as *mut _ as isize),
    );
}

unsafe fn select_list_row(list: HWND, index: i32) {
    let mut item = LVITEMW {
        stateMask: LVIS_SELECTED,
        state: LVIS_SELECTED,
        ..Default::default()
    };
    let _ = SendMessageW(
        list,
        LVM_SETITEMSTATE,
        WPARAM(index as usize),
        LPARAM(&mut item as *mut _ as isize),
    );
}

unsafe fn selected_list_row(list: HWND) -> Option<usize> {
    let idx = SendMessageW(
        list,
        LVM_GETNEXTITEM,
        WPARAM(usize::MAX),
        LPARAM(LVNI_SELECTED),
    )
    .0;
    usize::try_from(idx).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_ownership_covers_console_controls_only() {
        assert!(NativeSoftwareManagerDialog::owns_command(ID_MGR_TAB_SW));
        assert!(NativeSoftwareManagerDialog::owns_command(ID_SW_SEARCH_EDIT));
        assert!(NativeSoftwareManagerDialog::owns_command(ID_SYS_SAVE_ITEM));
        assert!(NativeSoftwareManagerDialog::owns_command(
            ID_SET_LANZOU_DOMAINS_EDIT
        ));
        assert!(!NativeSoftwareManagerDialog::owns_command(
            ID_AUTH_PASSWORD_EDIT
        ));
        assert!(!NativeSoftwareManagerDialog::owns_command(65_000));
    }

    #[test]
    fn parses_custom_lanzou_domains_cleanly() {
        let parsed =
            parse_lanzou_domains_text("https://lanzouy.com/test\nlanzouy.com, pan.lanzou9.cn ; ");
        assert_eq!(
            parsed,
            vec!["lanzouy.com".to_string(), "pan.lanzou9.cn".to_string()]
        );
    }

    #[test]
    fn search_filters_map_back_to_original_indices() {
        let items = vec![
            UserSoftwareEntry {
                id: "1".into(),
                name: "QQ".into(),
                category: "聊天与会议".into(),
                url: "https://im.qq.com/index/#/".into(),
                extraction_code: String::new(),
                deploy_kind: CustomDeployKind::SmartAuto,
                custom_silent_args: String::new(),
                shortcut_target_rel: String::new(),
                create_desktop_shortcut: true,
                create_start_menu_shortcut: false,
                file_size_hint: String::new(),
            },
            UserSoftwareEntry {
                id: "2".into(),
                name: "WeChat".into(),
                category: "聊天与会议".into(),
                url: "https://example.lanzouo.com/iWechat".into(),
                extraction_code: "1234".into(),
                deploy_kind: CustomDeployKind::SmartAuto,
                custom_silent_args: String::new(),
                shortcut_target_rel: String::new(),
                create_desktop_shortcut: true,
                create_start_menu_shortcut: false,
                file_size_hint: String::new(),
            },
        ];
        assert_eq!(filter_software_indices(&items, ""), vec![0, 1]);
        assert_eq!(filter_software_indices(&items, "lanzouo"), vec![1]);

        let systems = vec![CustomSystemImageEntry {
            id: "s1".into(),
            display_name: "Win11 24H2 Pro".into(),
            os_tag: "Win11".into(),
            download_url: "https://example.com/w11.iso".into(),
            extraction_code: String::new(),
            filename: String::new(),
            sha256: String::new(),
            description: String::new(),
            enabled: true,
        }];
        assert_eq!(filter_system_indices(&systems, "24h2"), vec![0]);
        assert!(filter_system_indices(&systems, "xp").is_empty());
    }
}
