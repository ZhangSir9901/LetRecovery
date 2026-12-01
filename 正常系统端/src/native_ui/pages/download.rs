//! 本文件核心作用：原生在线下载页面控件（自定义镜像、原版系统镜像与自定义常用软件三标签布局）。
//! Native online-resource page controls.
//!
//! This module only turns Win32 notifications into user intents.  Fetching the
//! remote catalogue and starting a download remain controller responsibilities.

use std::cell::{Cell, RefCell};

use windows::core::{w, PWSTR};
use windows::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{InvalidateRect, HFONT};
use windows::Win32::UI::Controls::{
    LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW, LVIF_TEXT, LVIS_SELECTED, LVITEMW, LVM_INSERTCOLUMNW,
    LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_NOCOLUMNHEADER,
    LVS_REPORT, LVS_SHOWSELALWAYS, LVS_SINGLESEL,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetClientRect, SendMessageW, SetWindowTextW, ShowWindow, BS_OWNERDRAW, ES_AUTOHSCROLL, SW_HIDE,
    SW_SHOW, WM_SETFONT, WS_BORDER, WS_TABSTOP, WS_VSCROLL,
};

use crate::core::native_download_controller::ResourceRow;
use crate::native_ui::controls::{child, move_layout_window as MoveWindow, wide};
use crate::native_ui::layout::measure_text;
use crate::native_ui::theme::{
    apply_control_theme, apply_list_view_theme, NativeControlKind, Palette,
};

pub const ID_TAB_CUSTOM_SYSTEM: u16 = 5_002;
pub const ID_TAB_SYSTEM: u16 = 5_000;
pub const ID_TAB_SOFTWARE: u16 = 5_001;
pub const ID_RESOURCE_LIST: u16 = 5_003;
pub const ID_SAVE_PATH: u16 = 5_004;
pub const ID_BROWSE: u16 = 5_005;
pub const ID_REFRESH: u16 = 5_006;
pub const ID_DOWNLOAD: u16 = 5_007;
pub const ID_INSTALL: u16 = 5_008;
pub const ID_SOFTWARE_CATEGORIES: u16 = 5_009;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DownloadTab {
    #[default]
    CustomSystemImage,
    OfficialSystemImage,
    Software,
}

unsafe fn insert_item(list: HWND, index: i32, value: &str) {
    let mut value = wide(value);
    let mut item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: index,
        pszText: PWSTR(value.as_mut_ptr()),
        ..Default::default()
    };
    let _ = SendMessageW(
        list,
        0x104D,
        WPARAM(0),
        LPARAM((&mut item as *mut LVITEMW) as isize),
    );
}

unsafe fn set_subitem(list: HWND, row: i32, column: i32, value: &str) {
    let mut value = wide(value);
    let mut item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row,
        iSubItem: column,
        pszText: PWSTR(value.as_mut_ptr()),
        ..Default::default()
    };
    let _ = SendMessageW(
        list,
        0x104C,
        WPARAM(0),
        LPARAM((&mut item as *mut LVITEMW) as isize),
    );
}

unsafe fn insert_category_column(list: HWND) {
    let mut title = wide("");
    let mut column = LVCOLUMNW {
        mask: LVCF_TEXT | LVCF_WIDTH,
        cx: 160,
        pszText: PWSTR(title.as_mut_ptr()),
        ..Default::default()
    };
    let _ = SendMessageW(
        list,
        LVM_INSERTCOLUMNW,
        WPARAM(0),
        LPARAM((&mut column as *mut LVCOLUMNW) as isize),
    );
}

unsafe fn set_selected_list_item(list: HWND, index: usize) {
    const LVM_SETITEMSTATE: u32 = 0x102B;
    let mut item = LVITEMW {
        stateMask: LVIS_SELECTED,
        state: LVIS_SELECTED,
        ..Default::default()
    };
    let _ = SendMessageW(
        list,
        LVM_SETITEMSTATE,
        WPARAM(index),
        LPARAM((&mut item as *mut LVITEMW) as isize),
    );
}

/// A side-effect-free request emitted by the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownloadIntent {
    SelectTab(DownloadTab),
    BrowseSaveFolder,
    RefreshCatalogue,
    DownloadSelected,
    InstallSelected,
}

pub struct DownloadLabels<'a> {
    pub custom_system_tab: &'a str,
    pub system_tab: &'a str,
    pub software_tab: &'a str,
    pub status_ready: &'a str,
    pub name_column: &'a str,
    pub type_column: &'a str,
    pub size_column: &'a str,
    pub code_column: &'a str,
    pub status_column: &'a str,
    pub save_path: &'a str,
    pub browse: &'a str,
    pub refresh: &'a str,
    pub download: &'a str,
    pub install: &'a str,
    pub open_link: &'a str,
}

/// Coordinates are logical pixels and are scaled by the caller-provided DPI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DownloadVerticalLayout {
    status_y: i32,
    status_height: i32,
    list_y: i32,
    list_height: i32,
    field_y: i32,
    actions_y: i32,
}

pub const fn is_web_link_tab(tab: DownloadTab) -> bool {
    matches!(tab, DownloadTab::CustomSystemImage | DownloadTab::Software)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DownloadColumnWidths {
    name: i32,
    resource_type: i32,
    size: i32,
}

fn download_column_widths(tab: DownloadTab, list_width: i32, dpi: u32) -> DownloadColumnWidths {
    let s = |value: i32| value * dpi.max(1) as i32 / 96;
    // Leave room for the vertical scrollbar and the list border so no horizontal scrollbar appears.
    let usable_width = (list_width - s(24)).max(0);
    match tab {
        DownloadTab::OfficialSystemImage => {
            let desired_trailing_width = s(112);
            let trailing_width = desired_trailing_width.min(usable_width * 2 / 5);
            let name_width = (usable_width - trailing_width).max(0);
            DownloadColumnWidths {
                name: name_width,
                resource_type: trailing_width,
                size: 0,
            }
        }
        DownloadTab::CustomSystemImage | DownloadTab::Software => {
            let code_width = s(88).min(usable_width / 4);
            let status_width = s(200).min(usable_width * 2 / 5);
            let name_width = (usable_width - code_width - status_width).max(0);
            DownloadColumnWidths {
                name: name_width,
                resource_type: code_width,
                size: status_width,
            }
        }
    }
}

fn download_vertical_layout(
    rect: PageRect,
    dpi: u32,
    requested_status_height: i32,
    show_save_path_row: bool,
) -> DownloadVerticalLayout {
    let s = |value: i32| value * dpi.max(1) as i32 / 96;
    let height = rect.height.max(0);
    let button_height = s(30).min(height);
    let gap = s(8);
    let page_bottom = rect.y + height;
    let actions_y = (page_bottom - button_height).max(rect.y);
    let field_y = if show_save_path_row {
        (actions_y - gap - button_height).max(rect.y)
    } else {
        actions_y
    };
    let status_y = (rect.y + button_height + s(10)).min(page_bottom);
    let status_bottom = (field_y - gap).max(status_y);
    let status_height = requested_status_height
        .max(0)
        .min((status_bottom - status_y).max(0));
    let list_y =
        (status_y + status_height + if status_height > 0 { gap } else { 0 }).min(status_bottom);
    DownloadVerticalLayout {
        status_y,
        status_height,
        list_y,
        list_height: (field_y - gap - list_y).max(0),
        field_y,
        actions_y,
    }
}

pub struct DownloadPage {
    pub tabs: [HWND; 3],
    pub status: HWND,
    pub software_categories: HWND,
    pub resources: HWND,
    pub save_path_label: HWND,
    pub save_path: HWND,
    pub browse: HWND,
    pub refresh: HWND,
    pub download: HWND,
    pub install: HWND,
    selected_tab: DownloadTab,
    list_width: Cell<i32>,
    dpi: Cell<u32>,
    font: Cell<HFONT>,
    status_text: RefCell<String>,
    type_col_label: RefCell<String>,
    size_col_label: RefCell<String>,
    code_col_label: RefCell<String>,
    status_col_label: RefCell<String>,
    install_label: RefCell<String>,
    open_link_label: RefCell<String>,
    last_rect: Cell<PageRect>,
}

impl DownloadPage {
    /// Creates hidden children. `show(true)` is required when the route becomes active.
    pub unsafe fn create(
        parent: HWND,
        font: HFONT,
        labels: &DownloadLabels<'_>,
    ) -> windows::core::Result<Self> {
        let tabs = [
            child(
                parent,
                w!("BUTTON"),
                labels.custom_system_tab,
                BS_OWNERDRAW | WS_TABSTOP.0 as i32,
                ID_TAB_CUSTOM_SYSTEM,
            )?,
            child(
                parent,
                w!("BUTTON"),
                labels.system_tab,
                BS_OWNERDRAW | WS_TABSTOP.0 as i32,
                ID_TAB_SYSTEM,
            )?,
            child(
                parent,
                w!("BUTTON"),
                labels.software_tab,
                BS_OWNERDRAW | WS_TABSTOP.0 as i32,
                ID_TAB_SOFTWARE,
            )?,
        ];
        let status = child(parent, w!("STATIC"), labels.status_ready, 0, 5_020)?;
        let software_categories = child(
            parent,
            w!("SysListView32"),
            "",
            (LVS_REPORT
                | LVS_SHOWSELALWAYS
                | LVS_NOCOLUMNHEADER
                | LVS_SINGLESEL
                | WS_BORDER.0
                | WS_VSCROLL.0
                | WS_TABSTOP.0) as i32,
            ID_SOFTWARE_CATEGORIES,
        )?;
        let _ = SendMessageW(
            software_categories,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            WPARAM(0),
            LPARAM((LVS_EX_DOUBLEBUFFER | LVS_EX_FULLROWSELECT) as isize),
        );
        insert_category_column(software_categories);
        let resources = child(
            parent,
            w!("SysListView32"),
            "",
            (LVS_REPORT | LVS_SHOWSELALWAYS | WS_BORDER.0 | WS_TABSTOP.0) as i32,
            ID_RESOURCE_LIST,
        )?;
        let _ = SendMessageW(
            resources,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            WPARAM(0),
            LPARAM((LVS_EX_DOUBLEBUFFER | LVS_EX_FULLROWSELECT) as isize),
        );
        insert_columns(resources, labels);

        let save_path_label = child(parent, w!("STATIC"), labels.save_path, 0, 5_021)?;
        let save_path = child(
            parent,
            w!("EDIT"),
            "",
            WS_TABSTOP.0 as i32 | ES_AUTOHSCROLL,
            ID_SAVE_PATH,
        )?;
        let browse = child(
            parent,
            w!("BUTTON"),
            labels.browse,
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_BROWSE,
        )?;
        let refresh = child(
            parent,
            w!("BUTTON"),
            labels.refresh,
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_REFRESH,
        )?;
        let download = child(
            parent,
            w!("BUTTON"),
            labels.download,
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_DOWNLOAD,
        )?;
        let install = child(
            parent,
            w!("BUTTON"),
            labels.install,
            BS_OWNERDRAW | WS_TABSTOP.0 as i32,
            ID_INSTALL,
        )?;

        let page = Self {
            tabs,
            status,
            software_categories,
            resources,
            save_path_label,
            save_path,
            browse,
            refresh,
            download,
            install,
            selected_tab: DownloadTab::CustomSystemImage,
            list_width: Cell::new(0),
            dpi: Cell::new(96),
            font: Cell::new(font),
            status_text: RefCell::new(labels.status_ready.to_owned()),
            type_col_label: RefCell::new(labels.type_column.to_owned()),
            size_col_label: RefCell::new(labels.size_column.to_owned()),
            code_col_label: RefCell::new(labels.code_column.to_owned()),
            status_col_label: RefCell::new(labels.status_column.to_owned()),
            install_label: RefCell::new(labels.install.to_owned()),
            open_link_label: RefCell::new(labels.open_link.to_owned()),
            last_rect: Cell::new(PageRect::default()),
        };
        page.apply_font(font);
        page.show(false);
        Ok(page)
    }

    pub fn selected_tab(&self) -> DownloadTab {
        self.selected_tab
    }

    pub fn select_tab(&mut self, tab: DownloadTab) {
        self.selected_tab = tab;
        let is_software = tab == DownloadTab::Software;
        let is_link_mode = is_web_link_tab(tab);
        unsafe {
            let _ = ShowWindow(
                self.software_categories,
                if is_software { SW_SHOW } else { SW_HIDE },
            );
            let save_vis = if is_link_mode { SW_HIDE } else { SW_SHOW };
            let _ = ShowWindow(self.save_path_label, save_vis);
            let _ = ShowWindow(self.save_path, save_vis);
            let _ = ShowWindow(self.browse, save_vis);
            let _ = ShowWindow(self.download, save_vis);
            let _ = ShowWindow(self.install, save_vis);
            if is_link_mode {
                set_column_titles(
                    self.resources,
                    &self.code_col_label.borrow(),
                    &self.status_col_label.borrow(),
                );
            } else {
                set_text(self.install, &self.install_label.borrow());
                set_column_titles(
                    self.resources,
                    &self.type_col_label.borrow(),
                    &self.size_col_label.borrow(),
                );
            }
            self.layout(self.last_rect.get(), self.dpi.get());
        }
    }

    pub unsafe fn relocalize(&self, labels: &DownloadLabels<'_>) {
        self.type_col_label.replace(labels.type_column.to_owned());
        self.size_col_label.replace(labels.size_column.to_owned());
        self.code_col_label.replace(labels.code_column.to_owned());
        self.status_col_label
            .replace(labels.status_column.to_owned());
        self.install_label.replace(labels.install.to_owned());
        self.open_link_label.replace(labels.open_link.to_owned());

        for (control, label) in self.tabs.into_iter().zip([
            labels.custom_system_tab,
            labels.system_tab,
            labels.software_tab,
        ]) {
            set_text(control, label);
        }
        self.set_status(labels.status_ready);
        set_text(self.save_path_label, labels.save_path);
        set_text(self.browse, labels.browse);
        set_text(self.refresh, labels.refresh);
        set_text(self.download, labels.download);
        if is_web_link_tab(self.selected_tab) {
            update_columns(
                self.resources,
                labels.name_column,
                labels.code_column,
                labels.status_column,
            );
        } else {
            set_text(self.install, labels.install);
            update_columns(
                self.resources,
                labels.name_column,
                labels.type_column,
                labels.size_column,
            );
        }
    }

    pub unsafe fn replace_rows(&self, rows: &[ResourceRow]) {
        let _ = SendMessageW(self.resources, 0x1009, WPARAM(0), LPARAM(0));
        for (row_index, row) in rows.iter().enumerate() {
            insert_item(self.resources, row_index as i32, &row.name);
            set_subitem(self.resources, row_index as i32, 1, &row.resource_type);
            set_subitem(self.resources, row_index as i32, 2, &row.size);
        }
        self.update_column_widths(self.list_width.get(), self.dpi.get());
        let _ = InvalidateRect(self.resources, None, true);
    }

    pub unsafe fn replace_software_categories(&self, categories: &[String], selected: usize) {
        const LVM_DELETEALLITEMS: u32 = 0x1009;
        let _ = SendMessageW(
            self.software_categories,
            LVM_DELETEALLITEMS,
            WPARAM(0),
            LPARAM(0),
        );
        for (index, category) in categories.iter().enumerate() {
            insert_item(self.software_categories, index as i32, category);
        }
        if selected < categories.len() {
            set_selected_list_item(self.software_categories, selected);
        }
        self.update_category_column_width();
    }

    pub unsafe fn selected_software_category(&self) -> Option<usize> {
        const LVM_GETNEXTITEM: u32 = 0x100C;
        const LVNI_SELECTED: isize = 0x0002;
        usize::try_from(
            SendMessageW(
                self.software_categories,
                LVM_GETNEXTITEM,
                WPARAM(usize::MAX),
                LPARAM(LVNI_SELECTED),
            )
            .0,
        )
        .ok()
    }

    pub unsafe fn select_resource(&self, index: usize) {
        set_selected_list_item(self.resources, index);
    }

    pub unsafe fn selected_resource(&self) -> Option<usize> {
        usize::try_from(SendMessageW(self.resources, 0x100C, WPARAM(usize::MAX), LPARAM(2)).0).ok()
    }

    /// Updates the status and immediately reserves the measured wrapped height.
    pub unsafe fn set_status(&self, value: &str) {
        set_text(self.status, value);
        self.status_text.replace(value.to_owned());
        let rect = self.last_rect.get();
        if rect.width > 0 && rect.height > 0 {
            self.layout(rect, self.dpi.get());
        }
    }

    /// Returns an intent only; the caller owns all network and task state changes.
    pub fn command_intent(command_id: u16) -> Option<DownloadIntent> {
        match command_id {
            ID_TAB_CUSTOM_SYSTEM => Some(DownloadIntent::SelectTab(DownloadTab::CustomSystemImage)),
            ID_TAB_SYSTEM => Some(DownloadIntent::SelectTab(DownloadTab::OfficialSystemImage)),
            ID_TAB_SOFTWARE => Some(DownloadIntent::SelectTab(DownloadTab::Software)),
            ID_BROWSE => Some(DownloadIntent::BrowseSaveFolder),
            ID_REFRESH => Some(DownloadIntent::RefreshCatalogue),
            ID_DOWNLOAD => Some(DownloadIntent::DownloadSelected),
            ID_INSTALL => Some(DownloadIntent::InstallSelected),
            _ => None,
        }
    }

    pub unsafe fn layout(&self, rect: PageRect, dpi: u32) {
        let s = |value: i32| value * dpi as i32 / 96;
        let width = rect.width.max(0);
        let height = rect.height.max(0);
        let gap = s(8);
        let tab_width = ((width - gap * 2) / 3).max(0);
        let button_height = s(30).min(height);
        for (index, tab) in self.tabs.iter().copied().enumerate() {
            let _ = MoveWindow(
                tab,
                rect.x + index as i32 * (tab_width + gap),
                rect.y,
                tab_width,
                button_height,
                false,
            );
        }
        self.last_rect.set(rect);
        self.dpi.set(dpi);
        let status_height = if self.status_text.borrow().is_empty() {
            0
        } else {
            measure_text(
                self.status,
                self.font.get(),
                &self.status_text.borrow(),
                Some(width),
            )
            .height
            .max(s(22))
        };
        let show_save_path_row = !is_web_link_tab(self.selected_tab);
        let vertical = download_vertical_layout(rect, dpi, status_height, show_save_path_row);
        let _ = MoveWindow(
            self.status,
            rect.x,
            vertical.status_y,
            width,
            vertical.status_height,
            false,
        );
        let category_width = if self.selected_tab == DownloadTab::Software {
            s(190).min((width / 3).max(0))
        } else {
            0
        };
        let list_gap = if category_width > 0 { gap } else { 0 };
        let resource_x = rect.x + category_width + list_gap;
        let resource_width = (width - category_width - list_gap).max(0);
        let _ = MoveWindow(
            self.software_categories,
            rect.x,
            vertical.list_y,
            category_width,
            vertical.list_height,
            false,
        );
        // LVM_SETCOLUMNWIDTH must use the post-MoveWindow client rectangle. Keeping the previous
        // page width here made the final row surface extend underneath the new scrollbar/frame.
        self.update_category_column_width();
        self.list_width.set(resource_width);
        let _ = MoveWindow(
            self.resources,
            resource_x,
            vertical.list_y,
            resource_width,
            vertical.list_height,
            false,
        );
        // Column widths use the lists' final client rectangles: run them once the batched moves
        // have been applied (inside the same layout commit). The page outlives the layout call.
        let page: *const Self = self;
        crate::native_ui::controls::after_layout_commit(move || unsafe {
            (*page).update_column_widths(resource_width, dpi);
            (*page).update_category_column_width();
        });
        // The lists move with MoveWindow(.., false), which repaints nothing, not even the part of
        // the page they uncover. Switching to the software tab left the old list pixels in the
        // gap between the two lists (a dark vertical bar), and page switches never repainted it.
        if let Ok(parent) = windows::Win32::UI::WindowsAndMessaging::GetParent(self.resources) {
            let area = RECT {
                left: rect.x,
                top: vertical.list_y,
                right: rect.x + width,
                bottom: vertical.list_y + vertical.list_height,
            };
            let _ = windows::Win32::Graphics::Gdi::RedrawWindow(
                parent,
                Some(&area),
                None,
                windows::Win32::Graphics::Gdi::RDW_INVALIDATE
                    | windows::Win32::Graphics::Gdi::RDW_ALLCHILDREN,
            );
        }

        let label_width = (measure_text(
            self.save_path_label,
            self.font.get(),
            &crate::tr!("保存位置:"),
            None,
        )
        .width
            + s(8))
        .clamp(s(72).min(width), (width / 3).max(s(72).min(width)));
        let browse_width =
            crate::native_ui::layout::fitted_button_width(self.browse, dpi, s(82)).min(width / 3);
        let _ = MoveWindow(
            self.save_path_label,
            rect.x,
            vertical.field_y + s(5),
            label_width,
            s(22),
            false,
        );
        let edit_x = rect.x + label_width;
        let edit_width = (width - label_width - browse_width - gap).max(0);
        let _ = MoveWindow(
            self.save_path,
            edit_x,
            vertical.field_y,
            edit_width,
            button_height,
            false,
        );
        let _ = MoveWindow(
            self.browse,
            edit_x + edit_width + gap,
            vertical.field_y,
            browse_width,
            button_height,
            false,
        );

        let action_width = s(96).min((width - gap * 2) / 3).max(0);
        let _ = MoveWindow(
            self.refresh,
            rect.x,
            vertical.actions_y,
            action_width,
            button_height,
            false,
        );
        let _ = MoveWindow(
            self.install,
            rect.x + width - action_width,
            vertical.actions_y,
            action_width,
            button_height,
            false,
        );
        let _ = MoveWindow(
            self.download,
            rect.x + width - action_width * 2 - gap,
            vertical.actions_y,
            action_width,
            button_height,
            false,
        );
    }

    pub unsafe fn show(&self, visible: bool) {
        for hwnd in self.controls() {
            let _ = ShowWindow(hwnd, if visible { SW_SHOW } else { SW_HIDE });
        }
        if visible && self.selected_tab != DownloadTab::Software {
            let _ = ShowWindow(self.software_categories, SW_HIDE);
        }
        if visible && is_web_link_tab(self.selected_tab) {
            let _ = ShowWindow(self.save_path_label, SW_HIDE);
            let _ = ShowWindow(self.save_path, SW_HIDE);
            let _ = ShowWindow(self.browse, SW_HIDE);
            let _ = ShowWindow(self.download, SW_HIDE);
            let _ = ShowWindow(self.install, SW_HIDE);
        }
    }

    pub unsafe fn apply_font(&self, font: HFONT) {
        self.font.set(font);
        for hwnd in self.controls() {
            let _ = SendMessageW(hwnd, WM_SETFONT, WPARAM(font.0 as usize), LPARAM(1));
        }
    }

    pub unsafe fn apply_theme(&self, palette: Palette) {
        let _ = apply_list_view_theme(self.resources, palette);
        let _ = apply_list_view_theme(self.software_categories, palette);
        for control in self.tabs.iter().copied().chain([
            self.browse,
            self.refresh,
            self.download,
            self.install,
        ]) {
            apply_control_theme(control, palette, NativeControlKind::General);
        }
        apply_control_theme(self.save_path, palette, NativeControlKind::Field);
        let _ = SendMessageW(
            self.resources,
            0x1001,
            WPARAM(0),
            LPARAM(palette.edit.0 as isize),
        );
        let _ = SendMessageW(
            self.resources,
            0x1026,
            WPARAM(0),
            LPARAM(palette.edit.0 as isize),
        );
        let _ = SendMessageW(
            self.resources,
            0x1024,
            WPARAM(0),
            LPARAM(palette.text.0 as isize),
        );
    }

    fn controls(&self) -> impl Iterator<Item = HWND> + '_ {
        self.tabs.iter().copied().chain([
            self.status,
            self.software_categories,
            self.resources,
            self.save_path_label,
            self.save_path,
            self.browse,
            self.refresh,
            self.download,
            self.install,
        ])
    }

    unsafe fn update_column_widths(&self, list_width: i32, dpi: u32) {
        let mut rect = RECT::default();
        let effective_width =
            if GetClientRect(self.resources, &mut rect).is_ok() && rect.right > rect.left {
                let client_w = (rect.right - rect.left).max(0);
                let s = |v: i32| v * dpi.max(1) as i32 / 96;
                // GetClientRect 已扣除垂直滚动条与边框；补回 download_column_widths 预留的 s(24) 后仅留 s(4) 防出现水平滚动条。
                (client_w + s(20)).max(0)
            } else {
                list_width
            };
        let widths = download_column_widths(self.selected_tab, effective_width, dpi);
        for (index, width) in [widths.name, widths.resource_type, widths.size]
            .into_iter()
            .enumerate()
        {
            let _ = SendMessageW(
                self.resources,
                0x101E, // LVM_SETCOLUMNWIDTH
                WPARAM(index),
                LPARAM(width as isize),
            );
        }
    }

    unsafe fn update_category_column_width(&self) {
        let mut rect = RECT::default();
        let _ = GetClientRect(self.software_categories, &mut rect);
        let width = (rect.right - rect.left).max(0);
        let _ = SendMessageW(
            self.software_categories,
            0x101E, // LVM_SETCOLUMNWIDTH
            WPARAM(0),
            LPARAM(width as isize),
        );
    }
}

unsafe fn insert_columns(list: HWND, labels: &DownloadLabels<'_>) {
    for (index, (title, width)) in [
        (labels.name_column, 330),
        (labels.type_column, 130),
        (labels.size_column, 110),
    ]
    .into_iter()
    .enumerate()
    {
        let mut text = wide(title);
        let mut column = LVCOLUMNW {
            mask: LVCF_TEXT | LVCF_WIDTH,
            cx: width,
            pszText: PWSTR(text.as_mut_ptr()),
            ..Default::default()
        };
        let _ = SendMessageW(
            list,
            LVM_INSERTCOLUMNW,
            WPARAM(index),
            LPARAM((&mut column as *mut LVCOLUMNW) as isize),
        );
    }
}

unsafe fn set_column_titles(list: HWND, col1: &str, col2: &str) {
    for (index, title) in [(1usize, col1), (2usize, col2)] {
        let mut text = wide(title);
        let mut column = LVCOLUMNW {
            mask: LVCF_TEXT,
            pszText: PWSTR(text.as_mut_ptr()),
            ..Default::default()
        };
        let _ = SendMessageW(
            list,
            0x1060,
            WPARAM(index),
            LPARAM((&mut column as *mut LVCOLUMNW) as isize),
        );
    }
}

unsafe fn update_columns(list: HWND, name_col: &str, col1: &str, col2: &str) {
    for (index, title) in [name_col, col1, col2].into_iter().enumerate() {
        let mut text = wide(title);
        let mut column = LVCOLUMNW {
            mask: LVCF_TEXT,
            pszText: PWSTR(text.as_mut_ptr()),
            ..Default::default()
        };
        let _ = SendMessageW(
            list,
            0x1060,
            WPARAM(index),
            LPARAM((&mut column as *mut LVCOLUMNW) as isize),
        );
    }
}

unsafe fn set_text(control: HWND, value: &str) {
    let value = wide(value);
    let _ = SetWindowTextW(control, windows::core::PCWSTR(value.as_ptr()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_mapped_without_starting_work() {
        assert_eq!(
            DownloadPage::command_intent(ID_TAB_CUSTOM_SYSTEM),
            Some(DownloadIntent::SelectTab(DownloadTab::CustomSystemImage))
        );
        assert_eq!(
            DownloadPage::command_intent(ID_TAB_SYSTEM),
            Some(DownloadIntent::SelectTab(DownloadTab::OfficialSystemImage))
        );
        assert_eq!(
            DownloadPage::command_intent(ID_TAB_SOFTWARE),
            Some(DownloadIntent::SelectTab(DownloadTab::Software))
        );
        assert_eq!(
            DownloadPage::command_intent(ID_REFRESH),
            Some(DownloadIntent::RefreshCatalogue)
        );
        assert_eq!(
            DownloadPage::command_intent(ID_INSTALL),
            Some(DownloadIntent::InstallSelected)
        );
        assert_eq!(DownloadPage::command_intent(4_999), None);
    }

    #[test]
    fn footer_is_anchored_inside_low_height_pages_at_100_and_200_percent() {
        for (rect, dpi) in [
            (
                PageRect {
                    x: 0,
                    y: 0,
                    width: 520,
                    height: 220,
                },
                96,
            ),
            (
                PageRect {
                    x: 20,
                    y: 30,
                    width: 1_040,
                    height: 440,
                },
                192,
            ),
        ] {
            let layout = download_vertical_layout(rect, dpi, 24 * dpi as i32 / 96, true);
            let button_height = 30 * dpi as i32 / 96;
            assert!(layout.actions_y + button_height <= rect.y + rect.height);
            assert!(layout.field_y <= layout.actions_y);
            assert!(layout.list_height >= 0);
        }
    }

    #[test]
    fn wrapped_status_pushes_the_catalogue_down_without_moving_the_footer() {
        let rect = PageRect {
            x: 0,
            y: 0,
            width: 900,
            height: 620,
        };
        let single = download_vertical_layout(rect, 96, 22, true);
        let wrapped = download_vertical_layout(rect, 96, 66, true);
        assert_eq!(single.field_y, wrapped.field_y);
        assert_eq!(single.actions_y, wrapped.actions_y);
        assert!(wrapped.list_y > single.list_y);
        assert_eq!(wrapped.list_height, single.list_height - 44);
        assert!(wrapped.status_y + wrapped.status_height <= wrapped.list_y);

        let software = download_vertical_layout(rect, 96, 22, false);
        assert!(software.list_height > single.list_height);
    }

    #[test]
    fn catalogue_columns_hide_fields_that_have_no_meaning_for_the_active_tab() {
        let official = download_column_widths(DownloadTab::OfficialSystemImage, 960, 96);
        assert!(official.name > official.resource_type);
        assert!(official.resource_type > 0);
        assert_eq!(official.size, 0);

        for tab in [DownloadTab::CustomSystemImage, DownloadTab::Software] {
            let widths = download_column_widths(tab, 960, 96);
            assert!(widths.name > widths.resource_type);
            assert!(widths.resource_type > 0);
            assert!(widths.size > 0);
        }
    }

    #[test]
    fn catalogue_columns_stay_non_negative_at_narrow_high_dpi_sizes() {
        for tab in [
            DownloadTab::CustomSystemImage,
            DownloadTab::OfficialSystemImage,
            DownloadTab::Software,
        ] {
            let widths = download_column_widths(tab, 48, 192);
            assert!(widths.name >= 0);
            assert!(widths.resource_type >= 0);
            assert!(widths.size >= 0);
        }
    }
}
