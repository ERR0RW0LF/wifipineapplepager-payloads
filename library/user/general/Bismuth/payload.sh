#!/bin/bash
# Title: Bismuth
# Description: A way easy way to create UIs for your payloads
# Author: ERR0RW0LF
# Version: b-0.1

# Other payloads can register their UI JSON files in ${_PAYLOAD_HOME}/pages/.
# Use the same structure as the main UI theme JSONs. A file can describe one
# dashboard with "menu_items", or a multi-page dashboard with "pages", each
# containing its own "page_index" and "menu_items".
#
# Unified JSON format for a payload UI:
# {
#   "screen_name": "payload_dashboard",
#   "status_bar": "default",
#   "windowed_canvas": false,
#   "cache_canvases": true,
#   "button_map": {
#     "a": "select",
#     "b": "back",
#     "up": "previous",
#     "down": "next",
#     "left": "back",
#     "right": "select"
#   },
#   "background": {
#     "layers": [
#       { "image_path": "assets/background.png", "x": 0, "y": 0 }
#     ],
#     "background_color": { "r": 0, "g": 0, "b": 0 }
#   },
#   "title_x": 52,
#   "title_y": 172,
#   "menu_items": [
#     {
#       "id": "item_id",
#       "x": 0,
#       "y": 0,
#       "layers": [
#         { "text": "Item label", "x": 10, "y": 20, "text_color_palette": "blue" },
#         { "image_path": "assets/item.png", "x": 10, "y": 40, "recolor_palette": "red" }
#       ],
#       "selected_layers": [
#         { "text": "Item label", "x": 10, "y": 20, "text_color_palette": "yellow" }
#       ],
#       "target": "next_dashboard",
#       "variable": "$_OPTIONAL_PAYLOAD_VARIABLE"
#     }
#   ]
# }
#
# For a multi-page dashboard, replace the top-level "menu_items" with:
# "pages": [
#   { "page_index": 0, "menu_items": [ ... ] },
#   { "page_index": 1, "menu_items": [ ... ] }
# ]
#
# Menu items use "layers" for their normal appearance and "selected_layers"
# for the selected appearance. Item "x" and "y" position its layers. An
# "unselectable": true item can display a heading or other non-interactive
# content. "title_x" and "title_y" position the dashboard title.
#
# A layer can use "text" or "image_path", with "x" and "y" coordinates.
# Text layers can also use "text_size" and "text_color_palette"; image layers
# can use "recolor_palette". Variable-backed layers use "variable_name".
# "use_template" names a UI-provided layer template. "string_template"
# configures variable text, for example:
#   "string_template": {
#     "text_size": "medium",
#     "text_color_palette": "gray",
#     "max_chars": 24,
#     "wrap_text": false,
#     "max_lines": 1
#   }
# A layer can center text within bounds with "center_text_within":
#   "center_text_within": {
#     "draw_bounds": false,
#     "start_x": 10, "end_x": 100,
#     "start_y": 20, "end_y": 40
#   }
#
# The dashboard can set "status_bar", "windowed_canvas",
# "cache_canvases", "background.background_color", and global "button_map".
# Pages can have a "page_index" and "menu_items"; page_index is omitted in
# some UI JSONs. A file can also wrap a UI definition under "template".
# "target" identifies the screen, dialog, or function invoked by an item. Use
# "variable" on an item or "variable_name" on a layer when the UI element is
# bound to a payload variable.
#
# A menu item can define its own "button_map" to change button behavior while
# that item is selected. It can contain only the buttons being customized:
#   "button_map": {
#     "right": "target details_dashboard item_id"
#   }
# Map actions can include "select", "back", "previous", "next", "noop",
# "previous_page", "next_page", "goto item_id", or "target screen_name
# item_id". The latter opens a screen and focuses a specific item. Item
# targets can also invoke dialogs or functions, for example "edit_string_dialog"
# or "function_save_wifi_client_mode".
#
# Some UI files wrap the dashboard definition in a top-level "template" key:
# {
#   "template": {
#     "screen_name": "payload_dashboard",
#     ...
#   }
# }
#
# Animation JSONs use a separate root structure:
# {
#   "animation": {
#     "frames": [
#       { "image_path": "assets/frame-1.png", "x": 0, "y": 0 }
#     ]
#   }
# }
#
# A layer with content supplied at runtime can add:
#   "dynamic": true,
#   "dynamic_source": "path/to/dynamic/source",
#   "refresh_interval": 5
# The dynamic source is a script executed to provide the content;
# refresh_interval is its refresh period in seconds.

