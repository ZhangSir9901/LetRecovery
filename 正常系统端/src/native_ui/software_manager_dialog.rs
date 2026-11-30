//! 本文件核心作用：可视化自用软件库与软件源管理 Win32 弹窗（支持蓝奏云单链接/提取码/文件夹一键读取、直链混合配置与批量粘贴导入）。

use std::cell::Cell;
use std::sync::mpsc::{self, Receiver};

use lr_core::custom_software_deploy::{
    CustomDeployKind, InstallDrivePreference, SoftwareInstallLocationConfig,
};
use lr_core::download_integrity::validate_download_url;
use lr_core::lanzou_parser::{
    is_lanzou_folder_url, is_lanzou_url, parse_batch_share_entries, parse_pasted_share_entry,
    LanzouFolderItem,
};
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows::Win32::UI::Controls::{
    LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW, LVIF_TEXT, LVIS_SELECTED, LVITEMW, LVM_DELETEALLITEMS,
    LVM_INSERTCOLUMNW, LVM_INSERTITEMW, LVM_SETCOLUMNWIDTH, LVM_SETEXTENDEDLISTVIEWSTYLE,
    LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_REPORT, LVS_SHOWSELALWAYS, LVS_SINGLESEL,
};
use windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    GetClientRect, GetWindowTextLengthW, GetWindowTextW, MoveWindow, SendMessageW, SetWindowTextW,
    ShowWindow, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_AUTORADIOBUTTON, BS_OWNERDRAW,
    CBS_DROPDOWNLIST, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE, ES_WANTRETURN, SW_HIDE,
    SW_SHOW, SW_SHOWNORMAL, WS_BORDER, WS_GROUP, WS_TABSTOP, WS_VSCROLL,
};

use super::controls::{child, wide};
use super::dialog::{DialogButtons, DialogResult, DialogShell, DialogSpec};
use super::layout::LayoutMetrics;
use super::theme::{apply_control_theme, apply_list_view_theme, NativeControlKind};
use super::GetDpiForWindow;
use crate::core::local_software_catalog::{
    ensure_executable_custom_apps_dirs, UserSoftwareEntry, UserSoftwareSourcesConfig,
};

const ID_SWM_LIST: u16 = 65_100;
const ID_SWM_NEW: u16 = 65_101;
const ID_SWM_DELETE: u16 = 65_102;
const ID_SWM_TOGGLE_BATCH: u16 = 65_103;
const ID_SWM_OPEN_LOCAL_DIR: u16 = 65_104;
const ID_SWM_NAME_EDIT: u16 = 65_105;
const ID_SWM_CATEGORY_EDIT: u16 = 65_106;
const ID_SWM_URL_EDIT: u16 = 65_107;
const ID_SWM_TEST_LINK: u16 = 65_108;
const ID_SWM_CODE_EDIT: u16 = 65_109;
const ID_SWM_STRATEGY_COMBO: u16 = 65_110;
const ID_SWM_SILENT_ARGS_EDIT: u16 = 65_111;
const ID_SWM_DESKTOP_CHK: u16 = 65_112;
const ID_SWM_START_MENU_CHK: u16 = 65_113;
const ID_SWM_SAVE_ITEM: u16 = 65_114;
const ID_SWM_BATCH_FOLDER_URL: u16 = 65_115;
const ID_SWM_BATCH_FOLDER_CODE: u16 = 65_116;
const ID_SWM_FETCH_FOLDER: u16 = 65_117;
const ID_SWM_BATCH_TEXT: u16 = 65_118;
const ID_SWM_CONFIRM_BATCH: u16 = 65_119;
const ID_SWM_CANCEL_BATCH: u16 = 65_120;
const ID_SWM_INCLUDE_OFFICIAL: u16 = 65_121;
const ID_SWM_LOC_D: u16 = 65_122;
const ID_SWM_LOC_C: u16 = 65_123;
const ID_SWM_LOC_CUSTOM: u16 = 65_124;
const ID_SWM_LOC_EDIT: u16 = 65_125;
const ID_SWM_LOC_BROWSE: u16 = 65_126;

const CB_ADDSTRING: u32 = 0x0143;
const CB_SETCURSEL: u32 = 0x014E;
const CB_GETCURSEL: u32 = 0x0147;
const LVM_SETITEMSTATE: u32 = 0x102B;
const LVM_GETNEXTITEM: u32 = 0x100C;
const LVNI_SELECTED: isize = 0x0002;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SoftwareManagerIntent {
    Apply {
        sources: UserSoftwareSourcesConfig,
        location: SoftwareInstallLocationConfig,
    },
    Close,
}

enum SwmAsyncResult {
    TestLink {
        ok: bool,
        message: String,
        resolved_name: Option<String>,
        file_size: Option<String>,
    },
    FetchFolder {
        result: Result<Vec<LanzouFolderItem>, String>,
        extraction_code: String,
    },
}

pub struct NativeSoftwareManagerDialog {
    pub shell: DialogShell,
    items: Vec<UserSoftwareEntry>,
    selected_index: Option<usize>,
    batch_mode: bool,
    async_rx: Option<Receiver<SwmAsyncResult>>,
    list_update_guard: Cell<bool>,

    list: HWND,
    btn_new: HWND,
    btn_delete: HWND,
    btn_toggle_batch: HWND,
    btn_open_local: HWND,

    // Single editor controls
    lbl_name: HWND,
    name_edit: HWND,
    lbl_category: HWND,
    category_edit: HWND,
    lbl_url: HWND,
    url_edit: HWND,
    btn_test_link: HWND,
    lbl_code: HWND,
    code_edit: HWND,
    lbl_strategy: HWND,
    strategy_combo: HWND,
    lbl_silent: HWND,
    silent_args_edit: HWND,
    desktop_chk: HWND,
    start_menu_chk: HWND,
    btn_save_item: HWND,

    // Batch / Lanzou folder import controls
    lbl_folder_url: HWND,
    batch_folder_url_edit: HWND,
    lbl_folder_code: HWND,
    batch_folder_code_edit: HWND,
    btn_fetch_folder: HWND,
    lbl_batch_text: HWND,
    batch_text_edit: HWND,
    btn_confirm_batch: HWND,
    btn_cancel_batch: HWND,

    status_label: HWND,

    // Global bar
    include_official_chk: HWND,
    location_d: HWND,
    location_c: HWND,
    location_custom: HWND,
    location_edit: HWND,
    location_browse: HWND,
}

impl NativeSoftwareManagerDialog {
    pub fn owns_command(command_id: u16) -> bool {
        (ID_SWM_NEW..=ID_SWM_LOC_BROWSE).contains(&command_id)
    }

    pub fn owns_list(&self, control: HWND) -> bool {
        control == self.list
    }

    pub unsafe fn create(
        owner: HWND,
        initial_sources: &UserSoftwareSourcesConfig,
        initial_location: &SoftwareInstallLocationConfig,
    ) -> windows::core::Result<Self> {
        let shell = DialogShell::create(
            owner,
            DialogSpec {
                window_title: crate::tr!("管理我的软件"),
                title: crate::tr!("管理我的软件源（蓝奏云 / 直链 / 本地目录）"),
                description: crate::tr!(
                    "直接配置蓝奏云分享链接+提取码或普通直链，支持文件夹批量导入；下载后按安装包/压缩包/单文件自动安装。"
                ),
                width: 920,
                height: 680,
                buttons: DialogButtons {
                    primary: crate::tr!("确定"),
                    secondary: None,
                    cancel: Some(crate::tr!("取消")),
                },
            },
        )?;
        let p = shell.content();
        let list = child(
            p,
            w!("SysListView32"),
            "",
            (LVS_REPORT
                | LVS_SHOWSELALWAYS
                | LVS_SINGLESEL
                | WS_BORDER.0
                | WS_VSCROLL.0
                | WS_TABSTOP.0) as i32,
            ID_SWM_LIST,
        )?;
        let _ = SendMessageW(
            list,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            WPARAM(0),
            LPARAM((LVS_EX_DOUBLEBUFFER | LVS_EX_FULLROWSELECT) as isize),
        );
        insert_list_columns(list);

        let btn_new = child(
            p,
            w!("BUTTON"),
            &crate::tr!("+ 新增软件"),
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_SWM_NEW,
        )?;
        let btn_delete = child(
            p,
            w!("BUTTON"),
            &crate::tr!("删除选中"),
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_SWM_DELETE,
        )?;
        let btn_toggle_batch = child(
            p,
            w!("BUTTON"),
            &crate::tr!("批量 / 文件夹导入"),
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_SWM_TOGGLE_BATCH,
        )?;
        let btn_open_local = child(
            p,
            w!("BUTTON"),
            &crate::tr!("打开本地目录"),
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_SWM_OPEN_LOCAL_DIR,
        )?;

        let lbl_name = child(p, w!("STATIC"), &crate::tr!("软件名称:"), 0, 65_130)?;
        let name_edit = child(
            p,
            w!("EDIT"),
            "",
            ES_AUTOHSCROLL | WS_BORDER.0 as i32 | WS_TABSTOP.0 as i32,
            ID_SWM_NAME_EDIT,
        )?;
        let lbl_category = child(p, w!("STATIC"), &crate::tr!("分类:"), 0, 65_131)?;
        let category_edit = child(
            p,
            w!("EDIT"),
            &crate::tr!("我的装机软件"),
            ES_AUTOHSCROLL | WS_BORDER.0 as i32 | WS_TABSTOP.0 as i32,
            ID_SWM_CATEGORY_EDIT,
        )?;
        let lbl_url = child(
            p,
            w!("STATIC"),
            &crate::tr!("下载链接（可直接粘贴“蓝奏云链接 + 密码”整段文本或普通直链）:"),
            0,
            65_132,
        )?;
        let url_edit = child(
            p,
            w!("EDIT"),
            "",
            ES_AUTOHSCROLL | WS_BORDER.0 as i32 | WS_TABSTOP.0 as i32,
            ID_SWM_URL_EDIT,
        )?;
        let btn_test_link = child(
            p,
            w!("BUTTON"),
            &crate::tr!("解析测试"),
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_SWM_TEST_LINK,
        )?;
        let lbl_code = child(p, w!("STATIC"), &crate::tr!("提取码(选填):"), 0, 65_133)?;
        let code_edit = child(
            p,
            w!("EDIT"),
            "",
            ES_AUTOHSCROLL | WS_BORDER.0 as i32 | WS_TABSTOP.0 as i32,
            ID_SWM_CODE_EDIT,
        )?;
        let lbl_strategy = child(p, w!("STATIC"), &crate::tr!("安装方式:"), 0, 65_134)?;
        let strategy_combo = child(
            p,
            w!("COMBOBOX"),
            "",
            CBS_DROPDOWNLIST | WS_VSCROLL.0 as i32 | WS_TABSTOP.0 as i32,
            ID_SWM_STRATEGY_COMBO,
        )?;
        for option in [
            crate::tr!("智能自动识别（推荐：自动判别安装/解压/单文件）"),
            crate::tr!("常规安装包（MSI / Inno / NSIS / 静默参数）"),
            crate::tr!("压缩包绿色解压（.7z / .zip / .rar）"),
            crate::tr!("单文件绿色工具（独立目录 + 快捷方式）"),
        ] {
            let text = wide(&option);
            let _ = SendMessageW(
                strategy_combo,
                CB_ADDSTRING,
                WPARAM(0),
                LPARAM(text.as_ptr() as isize),
            );
        }
        let _ = SendMessageW(strategy_combo, CB_SETCURSEL, WPARAM(0), LPARAM(0));

        let lbl_silent = child(
            p,
            w!("STATIC"),
            &crate::tr!("自定义静默参数（仅安装包覆盖时选填，如 /VERYSILENT，留空自动识别）:"),
            0,
            65_135,
        )?;
        let silent_args_edit = child(
            p,
            w!("EDIT"),
            "",
            ES_AUTOHSCROLL | WS_BORDER.0 as i32 | WS_TABSTOP.0 as i32,
            ID_SWM_SILENT_ARGS_EDIT,
        )?;
        let desktop_chk = child(
            p,
            w!("BUTTON"),
            &crate::tr!("桌面快捷方式"),
            BS_AUTOCHECKBOX | WS_TABSTOP.0 as i32,
            ID_SWM_DESKTOP_CHK,
        )?;
        let start_menu_chk = child(
            p,
            w!("BUTTON"),
            &crate::tr!("开始菜单快捷方式"),
            BS_AUTOCHECKBOX | WS_TABSTOP.0 as i32,
            ID_SWM_START_MENU_CHK,
        )?;
        set_checkbox(desktop_chk, true);
        set_checkbox(start_menu_chk, true);

        let btn_save_item = child(
            p,
            w!("BUTTON"),
            &crate::tr!("保存 / 添加到列表"),
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_SWM_SAVE_ITEM,
        )?;

        // Batch / folder controls
        let lbl_folder_url = child(
            p,
            w!("STATIC"),
            &crate::tr!("蓝奏云文件夹分享链接（自动读取文件夹内所有软件）:"),
            0,
            65_136,
        )?;
        let batch_folder_url_edit = child(
            p,
            w!("EDIT"),
            "",
            ES_AUTOHSCROLL | WS_BORDER.0 as i32 | WS_TABSTOP.0 as i32,
            ID_SWM_BATCH_FOLDER_URL,
        )?;
        let lbl_folder_code = child(p, w!("STATIC"), &crate::tr!("提取码:"), 0, 65_137)?;
        let batch_folder_code_edit = child(
            p,
            w!("EDIT"),
            "",
            ES_AUTOHSCROLL | WS_BORDER.0 as i32 | WS_TABSTOP.0 as i32,
            ID_SWM_BATCH_FOLDER_CODE,
        )?;
        let btn_fetch_folder = child(
            p,
            w!("BUTTON"),
            &crate::tr!("读取文件夹"),
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_SWM_FETCH_FOLDER,
        )?;
        let lbl_batch_text = child(
            p,
            w!("STATIC"),
            &crate::tr!("多行批量粘贴（每行一条，支持“软件名 蓝奏链接 密码”或直链）:"),
            0,
            65_138,
        )?;
        let batch_text_edit = child(
            p,
            w!("EDIT"),
            "",
            (WS_BORDER.0 | WS_VSCROLL.0 | WS_TABSTOP.0) as i32
                | ES_MULTILINE
                | ES_AUTOVSCROLL
                | ES_WANTRETURN,
            ID_SWM_BATCH_TEXT,
        )?;
        let btn_confirm_batch = child(
            p,
            w!("BUTTON"),
            &crate::tr!("确认批量加入列表"),
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_SWM_CONFIRM_BATCH,
        )?;
        let btn_cancel_batch = child(
            p,
            w!("BUTTON"),
            &crate::tr!("返回单条编辑"),
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_SWM_CANCEL_BATCH,
        )?;

        let status_label = child(
            p,
            w!("STATIC"),
            &crate::tr!(
                "提示：填写右侧信息后点“保存 / 添加到列表”，最后点底部“确定”保存全部配置。"
            ),
            0,
            65_139,
        )?;

        let include_official_chk = child(
            p,
            w!("BUTTON"),
            &crate::tr!("同时在软件列表中显示官方默认软件源（取消勾选则仅显示你的自用软件）"),
            BS_AUTOCHECKBOX | WS_TABSTOP.0 as i32,
            ID_SWM_INCLUDE_OFFICIAL,
        )?;
        set_checkbox(
            include_official_chk,
            initial_sources.include_official_source,
        );

        let location_d = child(
            p,
            w!("BUTTON"),
            &crate::tr!("默认装到 D 盘 (D:\\Program Files，无D盘自动转C盘)"),
            BS_AUTORADIOBUTTON | WS_GROUP.0 as i32 | WS_TABSTOP.0 as i32,
            ID_SWM_LOC_D,
        )?;
        let location_c = child(
            p,
            w!("BUTTON"),
            &crate::tr!("装到 C 盘 (C:\\Program Files)"),
            BS_AUTORADIOBUTTON | WS_TABSTOP.0 as i32,
            ID_SWM_LOC_C,
        )?;
        let location_custom = child(
            p,
            w!("BUTTON"),
            &crate::tr!("自定义目录:"),
            BS_AUTORADIOBUTTON | WS_TABSTOP.0 as i32,
            ID_SWM_LOC_CUSTOM,
        )?;
        let location_edit = child(
            p,
            w!("EDIT"),
            initial_location.custom_directory.trim(),
            ES_AUTOHSCROLL | WS_BORDER.0 as i32 | WS_TABSTOP.0 as i32,
            ID_SWM_LOC_EDIT,
        )?;
        let location_browse = child(
            p,
            w!("BUTTON"),
            &crate::tr!("浏览..."),
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_SWM_LOC_BROWSE,
        )?;

        let dialog = Self {
            shell,
            items: initial_sources.items.clone(),
            selected_index: if initial_sources.items.is_empty() {
                None
            } else {
                Some(0)
            },
            batch_mode: false,
            async_rx: None,
            list_update_guard: Cell::new(false),
            list,
            btn_new,
            btn_delete,
            btn_toggle_batch,
            btn_open_local,
            lbl_name,
            name_edit,
            lbl_category,
            category_edit,
            lbl_url,
            url_edit,
            btn_test_link,
            lbl_code,
            code_edit,
            lbl_strategy,
            strategy_combo,
            lbl_silent,
            silent_args_edit,
            desktop_chk,
            start_menu_chk,
            btn_save_item,
            lbl_folder_url,
            batch_folder_url_edit,
            lbl_folder_code,
            batch_folder_code_edit,
            btn_fetch_folder,
            lbl_batch_text,
            batch_text_edit,
            btn_confirm_batch,
            btn_cancel_batch,
            status_label,
            include_official_chk,
            location_d,
            location_c,
            location_custom,
            location_edit,
            location_browse,
        };

        dialog.init_location(initial_location);
        dialog.apply_theme();
        dialog.populate_list();
        if let Some(idx) = dialog.selected_index {
            dialog.load_item_into_editor(idx);
        } else {
            dialog.clear_editor();
        }
        dialog.sync_mode_visibility();
        dialog.layout();
        Ok(dialog)
    }

    pub unsafe fn show_modeless(&mut self) {
        self.shell.show_modeless();
    }

    pub unsafe fn relocalize_and_refresh(&mut self) {
        self.apply_theme();
        self.layout();
    }

    pub unsafe fn poll_async(&mut self) {
        let Some(rx) = &self.async_rx else {
            return;
        };
        let msg = match rx.try_recv() {
            Ok(msg) => msg,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.async_rx = None;
                let _ = EnableWindow(self.btn_test_link, true);
                let _ = EnableWindow(self.btn_fetch_folder, true);
                return;
            }
        };
        self.async_rx = None;
        let _ = EnableWindow(self.btn_test_link, true);
        let _ = EnableWindow(self.btn_fetch_folder, true);

        match msg {
            SwmAsyncResult::TestLink {
                ok,
                message,
                resolved_name,
                file_size,
            } => {
                self.set_status(&message);
                if ok {
                    if let Some(name_suggestion) = resolved_name {
                        if read_text(self.name_edit).trim().is_empty() {
                            let stem = name_suggestion
                                .rsplit_once('.')
                                .map(|(s, _)| s)
                                .unwrap_or(&name_suggestion);
                            set_text(self.name_edit, stem);
                        }
                    }
                    if let Some(sz) = file_size {
                        if let Some(idx) = self.selected_index {
                            if let Some(item) = self.items.get_mut(idx) {
                                item.file_size_hint = sz;
                            }
                        }
                    }
                }
            }
            SwmAsyncResult::FetchFolder {
                result,
                extraction_code,
            } => match result {
                Ok(folder_items) => {
                    if folder_items.is_empty() {
                        self.set_status("该蓝奏云文件夹内暂无文件，或提取码为空/不正确。");
                        return;
                    }
                    let count = folder_items.len();
                    let mut current_text = read_text(self.batch_text_edit);
                    if !current_text.trim().is_empty() && !current_text.ends_with('\n') {
                        current_text.push_str("\r\n");
                    }
                    for item in folder_items {
                        let clean_name = item
                            .name
                            .rsplit_once('.')
                            .map(|(s, _)| s)
                            .unwrap_or(&item.name);
                        if extraction_code.trim().is_empty() {
                            current_text
                                .push_str(&format!("{clean_name} | {}\r\n", item.share_url));
                        } else {
                            current_text.push_str(&format!(
                                "{clean_name} | {} | {}\r\n",
                                item.share_url,
                                extraction_code.trim()
                            ));
                        }
                    }
                    set_text(self.batch_text_edit, &current_text);
                    self.set_status(&format!(
                        "已从蓝奏云文件夹读取 {count} 个软件到下方文本框，请核对后点“确认批量加入列表”。"
                    ));
                }
                Err(err) => {
                    self.set_status(&format!("读取蓝奏云文件夹失败：{err}"));
                }
            },
        }
    }

    pub unsafe fn handle_list_selection_changed(&mut self) {
        if self.list_update_guard.get() {
            return;
        }
        let sel = SendMessageW(
            self.list,
            LVM_GETNEXTITEM,
            WPARAM(usize::MAX),
            LPARAM(LVNI_SELECTED),
        )
        .0;
        let Ok(idx) = usize::try_from(sel) else {
            return;
        };
        if idx < self.items.len() {
            self.selected_index = Some(idx);
            self.load_item_into_editor(idx);
        }
    }

    pub unsafe fn handle_command(&mut self, owner: HWND, command_id: u16) {
        match command_id {
            ID_SWM_NEW => {
                self.batch_mode = false;
                self.sync_mode_visibility();
                self.selected_index = None;
                self.clear_editor();
                self.set_status(
                    "已切换为新建条目，请填写软件名与蓝奏云/直链后点击“保存 / 添加到列表”。",
                );
            }
            ID_SWM_DELETE => {
                let Some(idx) = self.selected_index else {
                    self.set_status("请先在左侧列表选中要删除的软件。");
                    return;
                };
                if idx < self.items.len() {
                    let removed = self.items.remove(idx);
                    self.selected_index = if self.items.is_empty() {
                        None
                    } else {
                        Some(idx.min(self.items.len() - 1))
                    };
                    self.populate_list();
                    if let Some(new_idx) = self.selected_index {
                        self.load_item_into_editor(new_idx);
                    } else {
                        self.clear_editor();
                    }
                    self.set_status(&format!(
                        "已移除「{}」，点击底部“确定”保存变更。",
                        removed.name
                    ));
                }
            }
            ID_SWM_TOGGLE_BATCH => {
                self.batch_mode = !self.batch_mode;
                self.sync_mode_visibility();
                if self.batch_mode {
                    self.set_status("可读取整个蓝奏云文件夹，或每行一条粘贴“名称 链接 提取码”。");
                }
            }
            ID_SWM_CANCEL_BATCH => {
                self.batch_mode = false;
                self.sync_mode_visibility();
            }
            ID_SWM_OPEN_LOCAL_DIR => match ensure_executable_custom_apps_dirs() {
                Ok(root) => {
                    let verb = wide("open");
                    let target = wide(&root);
                    let _ = ShellExecuteW(
                        owner,
                        PCWSTR(verb.as_ptr()),
                        PCWSTR(target.as_ptr()),
                        PCWSTR::null(),
                        PCWSTR::null(),
                        SW_SHOWNORMAL,
                    );
                    self.set_status(&format!("已打开本地目录：{}", root.display()));
                }
                Err(e) => self.set_status(&format!("打开 custom_apps 目录失败：{e:#}")),
            },
            ID_SWM_TEST_LINK => {
                self.auto_split_pasted_url_field();
                let raw_url = read_text(self.url_edit).trim().to_owned();
                let code = read_text(self.code_edit).trim().to_owned();
                if raw_url.is_empty() {
                    self.set_status("请先填写蓝奏云分享链接或下载直链。");
                    return;
                }
                if is_lanzou_folder_url(&raw_url) {
                    self.batch_mode = true;
                    self.sync_mode_visibility();
                    set_text(self.batch_folder_url_edit, &raw_url);
                    set_text(self.batch_folder_code_edit, &code);
                    self.set_status(
                        "检测到蓝奏云文件夹链接，已切换到批量导入区，请点击“读取文件夹”。",
                    );
                    return;
                }
                if !is_lanzou_url(&raw_url) {
                    match validate_download_url(&raw_url, true) {
                        Ok(_) => self.set_status(
                            "✓ 这是有效直链格式（下载时将直接通过 aria2 多线程拉取）。",
                        ),
                        Err(e) => self.set_status(&format!("链接格式有误：{e}")),
                    }
                    return;
                }
                #[cfg(feature = "non-elevated-tests")]
                {
                    self.set_status("开发测试构建不发起外部蓝奏云网络请求。");
                }
                #[cfg(not(feature = "non-elevated-tests"))]
                {
                    let (tx, rx) = mpsc::channel();
                    self.async_rx = Some(rx);
                    let _ = EnableWindow(self.btn_test_link, false);
                    self.set_status("正在实时解析蓝奏云直链，请稍候...");
                    std::thread::spawn(move || {
                        let res =
                            match crate::download::lanzou::resolve_lanzou_share(&raw_url, &code) {
                                Ok(info) => SwmAsyncResult::TestLink {
                                    ok: true,
                                    message: format!(
                                        "✓ 解析成功：{}{}（下载时自动用 aria2 多线程加速）",
                                        info.filename,
                                        info.file_size
                                            .as_deref()
                                            .map(|s| format!(" · {s}"))
                                            .unwrap_or_default()
                                    ),
                                    resolved_name: Some(info.filename),
                                    file_size: info.file_size,
                                },
                                Err(err) => SwmAsyncResult::TestLink {
                                    ok: false,
                                    message: format!("✗ 解析失败：{err:#}"),
                                    resolved_name: None,
                                    file_size: None,
                                },
                            };
                        let _ = tx.send(res);
                    });
                }
            }
            ID_SWM_FETCH_FOLDER => {
                let raw = read_text(self.batch_folder_url_edit).trim().to_owned();
                let mut code = read_text(self.batch_folder_code_edit).trim().to_owned();
                let folder_url = if let Some(parsed) = parse_pasted_share_entry(&raw) {
                    if code.is_empty() && !parsed.extraction_code.is_empty() {
                        code = parsed.extraction_code.clone();
                        set_text(self.batch_folder_code_edit, &code);
                    }
                    set_text(self.batch_folder_url_edit, &parsed.url);
                    parsed.url
                } else {
                    raw
                };
                if !is_lanzou_url(&folder_url) {
                    self.set_status("请输入有效的蓝奏云文件夹分享链接。");
                    return;
                }
                #[cfg(feature = "non-elevated-tests")]
                {
                    let _ = code;
                    self.set_status("开发测试构建不发起外部蓝奏云网络请求。");
                }
                #[cfg(not(feature = "non-elevated-tests"))]
                {
                    let (tx, rx) = mpsc::channel();
                    self.async_rx = Some(rx);
                    let _ = EnableWindow(self.btn_fetch_folder, false);
                    self.set_status("正在读取蓝奏云文件夹列表...");
                    let code_for_result = code.clone();
                    std::thread::spawn(move || {
                        let result = crate::download::lanzou::resolve_lanzou_folder_items(
                            &folder_url,
                            &code,
                        )
                        .map_err(|e| format!("{e:#}"));
                        let _ = tx.send(SwmAsyncResult::FetchFolder {
                            result,
                            extraction_code: code_for_result,
                        });
                    });
                }
            }
            ID_SWM_CONFIRM_BATCH => {
                let text = read_text(self.batch_text_edit);
                let parsed = parse_batch_share_entries(&text);
                if parsed.is_empty() {
                    self.set_status("未能从文本中识别出任何 http/https 链接，请检查格式。");
                    return;
                }
                let mut added = 0usize;
                for item in parsed {
                    if validate_download_url(&item.url, true).is_err() {
                        continue;
                    }
                    let fallback_name = if item.name.is_empty() {
                        infer_name_from_url(&item.url)
                    } else {
                        item.name
                    };
                    self.items.push(UserSoftwareEntry {
                        id: String::new(),
                        name: fallback_name,
                        category: "我的装机软件".to_owned(),
                        url: item.url,
                        extraction_code: item.extraction_code,
                        deploy_kind: CustomDeployKind::SmartAuto,
                        custom_silent_args: String::new(),
                        shortcut_target_rel: String::new(),
                        create_desktop_shortcut: true,
                        create_start_menu_shortcut: true,
                        file_size_hint: String::new(),
                    });
                    added += 1;
                }
                self.batch_mode = false;
                self.sync_mode_visibility();
                if !self.items.is_empty() {
                    self.selected_index = Some(self.items.len() - 1);
                }
                self.populate_list();
                if let Some(idx) = self.selected_index {
                    self.load_item_into_editor(idx);
                }
                self.set_status(&format!(
                    "✓ 已批量加入 {added} 个软件到左侧列表！请点击底部“确定”保存全部配置。"
                ));
            }
            ID_SWM_SAVE_ITEM => {
                self.auto_split_pasted_url_field();
                let name = read_text(self.name_edit).trim().to_owned();
                let url = read_text(self.url_edit).trim().to_owned();
                let code = read_text(self.code_edit).trim().to_owned();
                let category = {
                    let raw = read_text(self.category_edit).trim().to_owned();
                    if raw.is_empty() {
                        "我的装机软件".to_owned()
                    } else {
                        raw
                    }
                };
                if url.is_empty() {
                    self.set_status("请填写下载链接（支持蓝奏云或 HTTP/HTTPS 直链）。");
                    return;
                }
                if let Err(e) = validate_download_url(&url, true) {
                    self.set_status(&format!("链接格式无效：{e}"));
                    return;
                }
                if is_lanzou_folder_url(&url) {
                    self.set_status(
                        "这是蓝奏云文件夹链接，请点左侧“批量 / 文件夹导入”读取全部文件。",
                    );
                    return;
                }
                let final_name = if name.is_empty() {
                    infer_name_from_url(&url)
                } else {
                    name
                };
                let deploy_kind =
                    match SendMessageW(self.strategy_combo, CB_GETCURSEL, WPARAM(0), LPARAM(0)).0 {
                        1 => CustomDeployKind::Installer,
                        2 => CustomDeployKind::ArchivePortable,
                        3 => CustomDeployKind::SingleExePortable,
                        _ => CustomDeployKind::SmartAuto,
                    };
                let entry = UserSoftwareEntry {
                    id: self
                        .selected_index
                        .and_then(|i| self.items.get(i))
                        .map(|existing| existing.id.clone())
                        .unwrap_or_default(),
                    name: final_name.clone(),
                    category,
                    url,
                    extraction_code: code,
                    deploy_kind,
                    custom_silent_args: read_text(self.silent_args_edit).trim().to_owned(),
                    shortcut_target_rel: String::new(),
                    create_desktop_shortcut: is_checkbox(self.desktop_chk),
                    create_start_menu_shortcut: is_checkbox(self.start_menu_chk),
                    file_size_hint: self
                        .selected_index
                        .and_then(|i| self.items.get(i))
                        .map(|existing| existing.file_size_hint.clone())
                        .unwrap_or_default(),
                };
                if let Some(idx) = self.selected_index.filter(|i| *i < self.items.len()) {
                    self.items[idx] = entry;
                } else {
                    self.items.push(entry);
                    self.selected_index = Some(self.items.len() - 1);
                }
                self.populate_list();
                self.set_status(&format!(
                    "✓ 已更新「{}」，可继续配置下一款或点底部“确定”保存。",
                    final_name
                ));
            }
            ID_SWM_LOC_D | ID_SWM_LOC_C | ID_SWM_LOC_CUSTOM => {
                self.sync_location_enable();
            }
            ID_SWM_LOC_BROWSE => {
                if let Some(path) = rfd::FileDialog::new().pick_folder() {
                    set_radio(self.location_d, false);
                    set_radio(self.location_c, false);
                    set_radio(self.location_custom, true);
                    set_text(self.location_edit, &path.to_string_lossy());
                    self.sync_location_enable();
                }
            }
            _ => {}
        }
    }

    pub unsafe fn take_intent(&mut self) -> Option<SoftwareManagerIntent> {
        let result = self.shell.take_result()?;
        match result {
            DialogResult::Primary => {
                let location = self.current_location_config();
                if let Err(err) = location.validate() {
                    self.set_status(&format!("安装目录配置无效：{err}"));
                    return None;
                }
                Some(SoftwareManagerIntent::Apply {
                    sources: UserSoftwareSourcesConfig {
                        include_official_source: is_checkbox(self.include_official_chk),
                        items: self.items.clone(),
                    },
                    location,
                })
            }
            DialogResult::Secondary | DialogResult::Cancel => Some(SoftwareManagerIntent::Close),
        }
    }

    unsafe fn auto_split_pasted_url_field(&self) {
        let raw = read_text(self.url_edit);
        if let Some(parsed) = parse_pasted_share_entry(&raw) {
            if parsed.url != raw.trim() {
                set_text(self.url_edit, &parsed.url);
            }
            if read_text(self.code_edit).trim().is_empty() && !parsed.extraction_code.is_empty() {
                set_text(self.code_edit, &parsed.extraction_code);
            }
            if read_text(self.name_edit).trim().is_empty() && !parsed.name.is_empty() {
                set_text(self.name_edit, &parsed.name);
            }
        }
    }

    unsafe fn init_location(&self, initial: &SoftwareInstallLocationConfig) {
        set_radio(
            self.location_d,
            initial.preference == InstallDrivePreference::PreferDDrive,
        );
        set_radio(
            self.location_c,
            initial.preference == InstallDrivePreference::ForceCDrive,
        );
        set_radio(
            self.location_custom,
            initial.preference == InstallDrivePreference::CustomPath,
        );
        self.sync_location_enable();
    }

    unsafe fn sync_location_enable(&self) {
        let _ = EnableWindow(self.location_edit, is_radio(self.location_custom));
    }

    unsafe fn current_location_config(&self) -> SoftwareInstallLocationConfig {
        let preference = if is_radio(self.location_c) {
            InstallDrivePreference::ForceCDrive
        } else if is_radio(self.location_custom) {
            InstallDrivePreference::CustomPath
        } else {
            InstallDrivePreference::PreferDDrive
        };
        SoftwareInstallLocationConfig {
            preference,
            custom_directory: read_text(self.location_edit).trim().to_owned(),
        }
    }

    unsafe fn clear_editor(&self) {
        set_text(self.name_edit, "");
        set_text(self.category_edit, &crate::tr!("我的装机软件"));
        set_text(self.url_edit, "");
        set_text(self.code_edit, "");
        let _ = SendMessageW(self.strategy_combo, CB_SETCURSEL, WPARAM(0), LPARAM(0));
        set_text(self.silent_args_edit, "");
        set_checkbox(self.desktop_chk, true);
        set_checkbox(self.start_menu_chk, true);
    }

    unsafe fn load_item_into_editor(&self, index: usize) {
        let Some(item) = self.items.get(index) else {
            return;
        };
        set_text(self.name_edit, &item.name);
        set_text(
            self.category_edit,
            if item.category.trim().is_empty() {
                "我的装机软件"
            } else {
                item.category.trim()
            },
        );
        set_text(self.url_edit, &item.url);
        set_text(self.code_edit, &item.extraction_code);
        let combo_idx = match item.deploy_kind {
            CustomDeployKind::SmartAuto => 0,
            CustomDeployKind::Installer => 1,
            CustomDeployKind::ArchivePortable => 2,
            CustomDeployKind::SingleExePortable | CustomDeployKind::FolderPortable => 3,
        };
        let _ = SendMessageW(
            self.strategy_combo,
            CB_SETCURSEL,
            WPARAM(combo_idx),
            LPARAM(0),
        );
        set_text(self.silent_args_edit, &item.custom_silent_args);
        set_checkbox(self.desktop_chk, item.create_desktop_shortcut);
        set_checkbox(self.start_menu_chk, item.create_start_menu_shortcut);
    }

    unsafe fn populate_list(&self) {
        self.list_update_guard.set(true);
        let _ = SendMessageW(self.list, LVM_DELETEALLITEMS, WPARAM(0), LPARAM(0));
        for (row, item) in self.items.iter().enumerate() {
            let source_label = if is_lanzou_url(&item.url) {
                if item.extraction_code.trim().is_empty() {
                    "蓝奏云"
                } else {
                    "蓝奏云(密码)"
                }
            } else {
                "直链"
            };
            let kind_label = match item.deploy_kind {
                CustomDeployKind::SmartAuto => "智能识别",
                CustomDeployKind::Installer => "安装包",
                CustomDeployKind::ArchivePortable => "压缩便携",
                CustomDeployKind::SingleExePortable => "单文件",
                CustomDeployKind::FolderPortable => "目录便携",
            };
            insert_row(self.list, row as i32, &item.name);
            set_subitem(
                self.list,
                row as i32,
                1,
                if item.category.trim().is_empty() {
                    "我的装机软件"
                } else {
                    item.category.trim()
                },
            );
            set_subitem(self.list, row as i32, 2, source_label);
            set_subitem(self.list, row as i32, 3, kind_label);
        }
        if let Some(sel) = self.selected_index.filter(|i| *i < self.items.len()) {
            select_list_row(self.list, sel);
        }
        self.list_update_guard.set(false);
    }

    unsafe fn sync_mode_visibility(&self) {
        let single_cmd = if self.batch_mode { SW_HIDE } else { SW_SHOW };
        let batch_cmd = if self.batch_mode { SW_SHOW } else { SW_HIDE };
        for hwnd in [
            self.lbl_name,
            self.name_edit,
            self.lbl_category,
            self.category_edit,
            self.lbl_url,
            self.url_edit,
            self.btn_test_link,
            self.lbl_code,
            self.code_edit,
            self.lbl_strategy,
            self.strategy_combo,
            self.lbl_silent,
            self.silent_args_edit,
            self.desktop_chk,
            self.start_menu_chk,
            self.btn_save_item,
        ] {
            let _ = ShowWindow(hwnd, single_cmd);
        }
        for hwnd in [
            self.lbl_folder_url,
            self.batch_folder_url_edit,
            self.lbl_folder_code,
            self.batch_folder_code_edit,
            self.btn_fetch_folder,
            self.lbl_batch_text,
            self.batch_text_edit,
            self.btn_confirm_batch,
            self.btn_cancel_batch,
        ] {
            let _ = ShowWindow(hwnd, batch_cmd);
        }
    }

    unsafe fn set_status(&self, msg: &str) {
        set_text(self.status_label, msg);
    }

    unsafe fn apply_theme(&self) {
        let palette = self.shell.palette();
        let _ = apply_list_view_theme(self.list, palette);
        for ctrl in [
            self.btn_new,
            self.btn_delete,
            self.btn_toggle_batch,
            self.btn_open_local,
            self.btn_test_link,
            self.btn_save_item,
            self.btn_fetch_folder,
            self.btn_confirm_batch,
            self.btn_cancel_batch,
            self.location_browse,
            self.desktop_chk,
            self.start_menu_chk,
            self.include_official_chk,
            self.location_d,
            self.location_c,
            self.location_custom,
        ] {
            apply_control_theme(ctrl, palette, NativeControlKind::General);
        }
        for edit in [
            self.name_edit,
            self.category_edit,
            self.url_edit,
            self.code_edit,
            self.silent_args_edit,
            self.batch_folder_url_edit,
            self.batch_folder_code_edit,
            self.batch_text_edit,
            self.location_edit,
        ] {
            apply_control_theme(edit, palette, NativeControlKind::Field);
        }
        apply_control_theme(self.strategy_combo, palette, NativeControlKind::Field);
    }

    unsafe fn layout(&self) {
        let parent = self.shell.content();
        let mut rect = RECT::default();
        let _ = GetClientRect(parent, &mut rect);
        let dpi = GetDpiForWindow(self.shell.hwnd()).max(96);
        let metrics = LayoutMetrics::for_dpi(dpi);
        let width = rect.right.max(0);
        let height = rect.bottom.max(0);
        let gap = scale(8, dpi);
        let btn_h = metrics.button_height;
        let edit_h = metrics.field_height.max(scale(26, dpi));
        let lbl_h = scale(20, dpi);
        let chk_h = scale(24, dpi);

        // Bottom global strip (include official + D:/C:/Custom location)
        let bottom_block_h = chk_h + gap + chk_h + gap + edit_h.max(btn_h);
        let body_h = (height - bottom_block_h - gap * 2).max(scale(200, dpi));

        let global_y = body_h + gap;
        let _ = MoveWindow(self.include_official_chk, 0, global_y, width, chk_h, true);
        let loc_r1_y = global_y + chk_h + gap;
        let half_w = (width - gap) / 2;
        let _ = MoveWindow(
            self.location_d,
            0,
            loc_r1_y,
            half_w + scale(60, dpi),
            chk_h,
            true,
        );
        let _ = MoveWindow(
            self.location_c,
            half_w + scale(60, dpi) + gap,
            loc_r1_y,
            (width - half_w - scale(60, dpi) - gap).max(80),
            chk_h,
            true,
        );
        let loc_r2_y = loc_r1_y + chk_h + gap;
        let custom_w = scale(104, dpi);
        let browse_w = scale(80, dpi);
        let _ = MoveWindow(self.location_custom, 0, loc_r2_y + 2, custom_w, chk_h, true);
        let _ = MoveWindow(
            self.location_edit,
            custom_w + gap,
            loc_r2_y,
            (width - custom_w - browse_w - gap * 2).max(100),
            edit_h,
            true,
        );
        let _ = MoveWindow(
            self.location_browse,
            width - browse_w,
            loc_r2_y,
            browse_w,
            btn_h,
            true,
        );

        // Left pane: list + 2x2 action buttons
        let left_w = ((width * 43) / 100).max(scale(260, dpi));
        let left_btns_h = btn_h * 2 + gap;
        let list_h = (body_h - left_btns_h - gap).max(scale(120, dpi));
        let _ = MoveWindow(self.list, 0, 0, left_w, list_h, true);
        layout_list_columns(self.list, left_w, dpi);

        let col_btn_w = ((left_w - gap) / 2).max(scale(90, dpi));
        let r1_y = list_h + gap;
        let r2_y = r1_y + btn_h + gap;
        let _ = MoveWindow(self.btn_new, 0, r1_y, col_btn_w, btn_h, true);
        let _ = MoveWindow(
            self.btn_delete,
            col_btn_w + gap,
            r1_y,
            left_w - col_btn_w - gap,
            btn_h,
            true,
        );
        let _ = MoveWindow(self.btn_toggle_batch, 0, r2_y, col_btn_w, btn_h, true);
        let _ = MoveWindow(
            self.btn_open_local,
            col_btn_w + gap,
            r2_y,
            left_w - col_btn_w - gap,
            btn_h,
            true,
        );

        // Right pane
        let right_x = left_w + scale(14, dpi);
        let right_w = (width - right_x).max(scale(260, dpi));
        let status_h = scale(42, dpi);
        let status_y = (body_h - status_h).max(0);
        let _ = MoveWindow(
            self.status_label,
            right_x,
            status_y,
            right_w,
            status_h,
            true,
        );

        // View A: Single item editor
        let cat_w = scale(125, dpi);
        let lbl_name_w = scale(72, dpi);
        let lbl_cat_w = scale(42, dpi);
        let name_edit_w = (right_w - lbl_name_w - lbl_cat_w - cat_w - gap * 2).max(scale(90, dpi));
        let mut y = 0;
        let _ = MoveWindow(self.lbl_name, right_x, y + 4, lbl_name_w, lbl_h, true);
        let _ = MoveWindow(
            self.name_edit,
            right_x + lbl_name_w,
            y,
            name_edit_w,
            edit_h,
            true,
        );
        let cat_lbl_x = right_x + lbl_name_w + name_edit_w + gap;
        let _ = MoveWindow(self.lbl_category, cat_lbl_x, y + 4, lbl_cat_w, lbl_h, true);
        let _ = MoveWindow(
            self.category_edit,
            cat_lbl_x + lbl_cat_w,
            y,
            cat_w,
            edit_h,
            true,
        );

        y += edit_h + gap * 2;
        let _ = MoveWindow(self.lbl_url, right_x, y, right_w, lbl_h, true);
        y += lbl_h + scale(4, dpi);
        let test_w = scale(92, dpi);
        let _ = MoveWindow(
            self.url_edit,
            right_x,
            y,
            (right_w - test_w - gap).max(100),
            edit_h,
            true,
        );
        let _ = MoveWindow(
            self.btn_test_link,
            right_x + right_w - test_w,
            y,
            test_w,
            btn_h,
            true,
        );

        y += edit_h.max(btn_h) + gap * 2;
        let lbl_code_w = scale(92, dpi);
        let code_w = scale(88, dpi);
        let lbl_strat_w = scale(72, dpi);
        let _ = MoveWindow(self.lbl_code, right_x, y + 4, lbl_code_w, lbl_h, true);
        let _ = MoveWindow(
            self.code_edit,
            right_x + lbl_code_w,
            y,
            code_w,
            edit_h,
            true,
        );
        let strat_lbl_x = right_x + lbl_code_w + code_w + gap;
        let _ = MoveWindow(
            self.lbl_strategy,
            strat_lbl_x,
            y + 4,
            lbl_strat_w,
            lbl_h,
            true,
        );
        let _ = MoveWindow(
            self.strategy_combo,
            strat_lbl_x + lbl_strat_w,
            y,
            (right_x + right_w - strat_lbl_x - lbl_strat_w).max(120),
            scale(200, dpi),
            true,
        );

        y += edit_h + gap * 2;
        let _ = MoveWindow(self.lbl_silent, right_x, y, right_w, lbl_h, true);
        y += lbl_h + scale(4, dpi);
        let _ = MoveWindow(self.silent_args_edit, right_x, y, right_w, edit_h, true);

        y += edit_h + gap * 2;
        let save_w = scale(152, dpi);
        let chk_w = ((right_w - save_w - gap * 2) / 2).max(scale(90, dpi));
        let _ = MoveWindow(self.desktop_chk, right_x, y + 3, chk_w, chk_h, true);
        let _ = MoveWindow(
            self.start_menu_chk,
            right_x + chk_w + gap,
            y + 3,
            chk_w,
            chk_h,
            true,
        );
        let _ = MoveWindow(
            self.btn_save_item,
            right_x + right_w - save_w,
            y,
            save_w,
            btn_h,
            true,
        );

        // View B: Batch & Lanzou folder import
        let mut by = 0;
        let _ = MoveWindow(self.lbl_folder_url, right_x, by, right_w, lbl_h, true);
        by += lbl_h + scale(4, dpi);
        let f_code_lbl_w = scale(52, dpi);
        let f_code_w = scale(68, dpi);
        let f_btn_w = scale(96, dpi);
        let f_url_w = (right_w - f_code_lbl_w - f_code_w - f_btn_w - gap * 2).max(100);
        let _ = MoveWindow(
            self.batch_folder_url_edit,
            right_x,
            by,
            f_url_w,
            edit_h,
            true,
        );
        let _ = MoveWindow(
            self.lbl_folder_code,
            right_x + f_url_w + gap,
            by + 4,
            f_code_lbl_w,
            lbl_h,
            true,
        );
        let _ = MoveWindow(
            self.batch_folder_code_edit,
            right_x + f_url_w + gap + f_code_lbl_w,
            by,
            f_code_w,
            edit_h,
            true,
        );
        let _ = MoveWindow(
            self.btn_fetch_folder,
            right_x + right_w - f_btn_w,
            by,
            f_btn_w,
            btn_h,
            true,
        );

        by += edit_h.max(btn_h) + gap * 2;
        let _ = MoveWindow(self.lbl_batch_text, right_x, by, right_w, lbl_h, true);
        by += lbl_h + scale(4, dpi);
        let batch_btn_y = (status_y - btn_h - gap).max(by + scale(60, dpi));
        let batch_edit_h = (batch_btn_y - by - gap).max(scale(60, dpi));
        let _ = MoveWindow(
            self.batch_text_edit,
            right_x,
            by,
            right_w,
            batch_edit_h,
            true,
        );
        let b_btn_w = ((right_w - gap) / 2).max(scale(110, dpi));
        let _ = MoveWindow(
            self.btn_confirm_batch,
            right_x,
            batch_btn_y,
            b_btn_w,
            btn_h,
            true,
        );
        let _ = MoveWindow(
            self.btn_cancel_batch,
            right_x + b_btn_w + gap,
            batch_btn_y,
            right_w - b_btn_w - gap,
            btn_h,
            true,
        );
    }
}

fn infer_name_from_url(raw_url: &str) -> String {
    let base = raw_url.split(['?', '#']).next().unwrap_or(raw_url);
    let last = base.rsplit('/').next().unwrap_or("自定义软件").trim();
    if last.is_empty() {
        return "自定义软件".to_owned();
    }
    let stem = last.rsplit_once('.').map(|(s, _)| s).unwrap_or(last);
    if stem.is_empty() {
        last.to_owned()
    } else {
        stem.to_owned()
    }
}

fn scale(value: i32, dpi: u32) -> i32 {
    ((i64::from(value) * i64::from(dpi.max(1)) + 48) / 96) as i32
}

unsafe fn set_text(control: HWND, text: &str) {
    let w = wide(text);
    let _ = SetWindowTextW(control, PCWSTR(w.as_ptr()));
}

unsafe fn read_text(control: HWND) -> String {
    let len = GetWindowTextLengthW(control).max(0) as usize;
    let mut buf = vec![0u16; len + 1];
    let copied = GetWindowTextW(control, &mut buf).max(0) as usize;
    String::from_utf16_lossy(&buf[..copied.min(buf.len())])
}

unsafe fn set_checkbox(control: HWND, checked: bool) {
    let _ = SendMessageW(
        control,
        BM_SETCHECK,
        WPARAM(usize::from(checked)),
        LPARAM(0),
    );
}

unsafe fn is_checkbox(control: HWND) -> bool {
    SendMessageW(control, BM_GETCHECK, WPARAM(0), LPARAM(0)).0 == 1
}

unsafe fn set_radio(control: HWND, checked: bool) {
    let _ = SendMessageW(
        control,
        BM_SETCHECK,
        WPARAM(usize::from(checked)),
        LPARAM(0),
    );
}

unsafe fn is_radio(control: HWND) -> bool {
    SendMessageW(control, BM_GETCHECK, WPARAM(0), LPARAM(0)).0 == 1
}

unsafe fn insert_list_columns(list: HWND) {
    for (idx, (title, w_px)) in [("名称", 130), ("分类", 82), ("来源", 76), ("安装方式", 76)]
        .into_iter()
        .enumerate()
    {
        let mut t = wide(title);
        let mut col = LVCOLUMNW {
            mask: LVCF_TEXT | LVCF_WIDTH,
            cx: w_px,
            pszText: PWSTR(t.as_mut_ptr()),
            ..Default::default()
        };
        let _ = SendMessageW(
            list,
            LVM_INSERTCOLUMNW,
            WPARAM(idx),
            LPARAM((&mut col as *mut LVCOLUMNW) as isize),
        );
    }
}

unsafe fn layout_list_columns(list: HWND, list_width: i32, dpi: u32) {
    let usable = (list_width - scale(20, dpi)).max(120);
    let c1 = usable * 38 / 100;
    let c2 = usable * 22 / 100;
    let c3 = usable * 20 / 100;
    let c4 = (usable - c1 - c2 - c3).max(40);
    for (idx, w) in [c1, c2, c3, c4].into_iter().enumerate() {
        let _ = SendMessageW(list, LVM_SETCOLUMNWIDTH, WPARAM(idx), LPARAM(w as isize));
    }
}

unsafe fn insert_row(list: HWND, index: i32, value: &str) {
    let mut t = wide(value);
    let mut item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: index,
        pszText: PWSTR(t.as_mut_ptr()),
        ..Default::default()
    };
    let _ = SendMessageW(
        list,
        LVM_INSERTITEMW,
        WPARAM(0),
        LPARAM((&mut item as *mut LVITEMW) as isize),
    );
}

unsafe fn set_subitem(list: HWND, row: i32, col: i32, value: &str) {
    let mut t = wide(value);
    let mut item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row,
        iSubItem: col,
        pszText: PWSTR(t.as_mut_ptr()),
        ..Default::default()
    };
    let _ = SendMessageW(
        list,
        0x104C, // LVM_SETITEMTEXTW
        WPARAM(0),
        LPARAM((&mut item as *mut LVITEMW) as isize),
    );
}

unsafe fn select_list_row(list: HWND, row: usize) {
    let mut item = LVITEMW {
        stateMask: LVIS_SELECTED,
        state: LVIS_SELECTED,
        ..Default::default()
    };
    let _ = SendMessageW(
        list,
        LVM_SETITEMSTATE,
        WPARAM(row),
        LPARAM((&mut item as *mut LVITEMW) as isize),
    );
}
