//! View-index paging.

use std::fs;

use crate::data::ViewIndexPage;
use crate::error::Result;

use super::block_finder::{index_view_numbers, parse_index_file, ViewIndexEntry};

/// Read pages of the per-view block index.
pub trait ViewIndexReader {
    /// Read up to `page_size` index entries starting at `starting_view_number`.
    fn get_view_index_page(&self, starting_view_number: i64, page_size: i64) -> ViewIndexPage;
}

/// A view-index reader backed by the on-disk index directory.
pub struct ViewIndexReaderOnFile {
    block_index_dir: std::path::PathBuf,
}

impl ViewIndexReaderOnFile {
    /// Construct a reader rooted at the block-index directory.
    pub fn new(block_index_dir: impl Into<std::path::PathBuf>) -> Self {
        ViewIndexReaderOnFile {
            block_index_dir: block_index_dir.into(),
        }
    }

    /// Fallible variant of [`get_view_index_page`].
    pub fn try_get_view_index_page(
        &self,
        starting_view_number: i64,
        page_size: i64,
    ) -> Result<ViewIndexPage> {
        if starting_view_number < 0 || page_size <= 0 {
            return Err(crate::error::BlockChainError::io_msg(
                "startingViewNumber must be non-negative and pageSize must be positive",
            ));
        }
        let mut page = ViewIndexPage {
            total_count: 0,
            start_index: starting_view_number,
            entries: Vec::new(),
        };
        let index_files = index_view_numbers(&self.block_index_dir);
        let mut selected = 0i64;
        for (view_number, path) in index_files {
            if view_number < starting_view_number {
                continue;
            }
            if selected >= page_size {
                break;
            }
            selected += 1;
            let contents = match fs::read_to_string(&path) {
                Ok(c) => c,
                Err(_) => continue,
            };
            match parse_index_file(&contents) {
                Some((consensus, business)) => {
                    page.entries.push(ViewIndexEntry::new(
                        view_number.to_string(),
                        consensus,
                        business,
                    ));
                }
                None => continue,
            }
        }
        page.total_count = page.entries.len() as i32;
        Ok(page)
    }
}

impl ViewIndexReader for ViewIndexReaderOnFile {
    fn get_view_index_page(&self, starting_view_number: i64, page_size: i64) -> ViewIndexPage {
        self.try_get_view_index_page(starting_view_number, page_size)
            .unwrap_or_else(|_| ViewIndexPage {
                total_count: 0,
                start_index: starting_view_number.max(0),
                entries: Vec::new(),
            })
    }
}
