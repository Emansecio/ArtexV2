package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	MaxTaskCategoryNameRunes = 80
	MaxTaskCategoryBatchSize = 100
)

var (
	ErrTaskCategoryInvalid      = errors.New("invalid task category")
	ErrTaskCategoryNameConflict = errors.New("task category name already exists")
	ErrTaskCategoryNotFound     = errors.New("task category not found")
	ErrTaskCategoryTaskNotFound = errors.New("task not found")
)

// TaskCategory is a globally reusable task grouping label.
type TaskCategory struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	NKey      string    `json:"-"`
	TaskCount int       `json:"task_count"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

const (
	taskCategoryCols = `category.id, category.name, category.nkey, count(task.id) FILTER (WHERE task.deleted_at IS NULL), category.created_at, category.updated_at`
	taskCategoryByID = `SELECT ` + taskCategoryCols + ` FROM task_categories category LEFT JOIN tasks task ON task.category_id=category.id WHERE category.id=$1 GROUP BY category.id`
)

func scanTaskCategory(row rowScanner) (TaskCategory, error) {
	var c TaskCategory
	return c, row.Scan(&c.ID, &c.Name, &c.NKey, &c.TaskCount, &c.CreatedAt, &c.UpdatedAt)
}

func scanTaskCategoryPtr(row rowScanner) (*TaskCategory, error) {
	c, err := scanTaskCategory(row)
	return &c, err
}

func normalizeTaskCategoryName(name string) (string, string, error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" {
		return "", "", fmt.Errorf("%w: name is required", ErrTaskCategoryInvalid)
	}
	if utf8.RuneCountInString(name) > MaxTaskCategoryNameRunes {
		return "", "", fmt.Errorf("%w: name exceeds %d characters", ErrTaskCategoryInvalid, MaxTaskCategoryNameRunes)
	}
	return name, strings.ToLower(name), nil
}

func taskCategoryUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (d *DB) CreateTaskCategory(name string) (*TaskCategory, error) {
	name, nkey, err := normalizeTaskCategoryName(name)
	if err != nil {
		return nil, err
	}
	c, err := scanTaskCategory(d.QueryRow(`
WITH inserted AS (INSERT INTO task_categories(name, nkey) VALUES ($1,$2) ON CONFLICT (nkey) DO NOTHING RETURNING *)
SELECT inserted.id, inserted.name, inserted.nkey, 0, inserted.created_at, inserted.updated_at FROM inserted`, name, nkey))
	if err == sql.ErrNoRows {
		return nil, ErrTaskCategoryNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (d *DB) ListTaskCategories() ([]*TaskCategory, error) {
	out, err := querySlice(d, scanTaskCategoryPtr, `
SELECT `+taskCategoryCols+` FROM task_categories category LEFT JOIN tasks task ON task.category_id=category.id
GROUP BY category.id ORDER BY category.name, category.id`)
	return nonNil(out), err
}

func (d *DB) GetTaskCategory(id int64) (*TaskCategory, error) {
	return queryOne(d, scanTaskCategory, taskCategoryByID, id)
}

func (d *DB) RenameTaskCategory(id int64, name string) (*TaskCategory, error) {
	name, nkey, err := normalizeTaskCategoryName(name)
	if err != nil {
		return nil, err
	}
	c, err := scanTaskCategory(d.QueryRow(`
WITH updated AS (UPDATE task_categories SET name=$2, nkey=$3 WHERE id=$1 RETURNING *)
SELECT updated.id, updated.name, updated.nkey,
       (SELECT count(*) FROM tasks WHERE category_id=updated.id AND deleted_at IS NULL),
       updated.created_at, updated.updated_at FROM updated`, id, name, nkey))
	if err == sql.ErrNoRows {
		return nil, ErrTaskCategoryNotFound
	}
	if taskCategoryUniqueViolation(err) {
		return nil, ErrTaskCategoryNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// DeleteTaskCategory removes a category; tasks become uncategorized via FK ON DELETE SET NULL.
func (d *DB) DeleteTaskCategory(id int64) (bool, error) {
	n, err := execAffected(d, `DELETE FROM task_categories WHERE id=$1`, id)
	return n > 0, err
}

// SetTaskCategory updates one live task (nil = uncategorized).
func (d *DB) SetTaskCategory(taskID int64, categoryID *int64) (*TaskCategory, error) {
	if categoryID == nil {
		n, err := execAffected(d, `UPDATE tasks SET category_id=NULL WHERE id=$1 AND deleted_at IS NULL`, taskID)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, ErrTaskCategoryTaskNotFound
		}
		return nil, nil
	}
	if *categoryID <= 0 {
		return nil, fmt.Errorf("%w: category id must be positive", ErrTaskCategoryInvalid)
	}
	var out *TaskCategory
	err := withTx(d, func(tx *sql.Tx) error {
		if ok, err := queryScalar[bool](tx, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, taskID); err != nil {
			return err
		} else if !ok {
			return ErrTaskCategoryTaskNotFound
		}
		if ok, err := queryScalar[bool](tx, `SELECT EXISTS(SELECT 1 FROM task_categories WHERE id=$1)`, *categoryID); err != nil {
			return err
		} else if !ok {
			return ErrTaskCategoryNotFound
		}
		if n, err := execAffected(tx, `UPDATE tasks SET category_id=$2 WHERE id=$1 AND deleted_at IS NULL`, taskID, *categoryID); err != nil {
			return err
		} else if n == 0 {
			return ErrTaskCategoryTaskNotFound
		}
		// Separate post-UPDATE SELECT so MVCC snapshot reflects the moved task.
		c, err := scanTaskCategory(tx.QueryRow(taskCategoryByID, *categoryID))
		if err == sql.ErrNoRows {
			return ErrTaskCategoryNotFound
		}
		if err != nil {
			return err
		}
		out = &c
		return nil
	})
	return out, err
}

// SetTasksCategory moves several tasks into one category (nil = uncategorized) atomically.
func (d *DB) SetTasksCategory(taskIDs []int64, categoryID *int64) ([]int64, *TaskCategory, error) {
	if len(taskIDs) == 0 {
		return nil, nil, fmt.Errorf("%w: task ids are required", ErrTaskCategoryInvalid)
	}
	if len(taskIDs) > MaxTaskCategoryBatchSize {
		return nil, nil, fmt.Errorf("%w: at most %d tasks per request", ErrTaskCategoryInvalid, MaxTaskCategoryBatchSize)
	}
	for _, id := range taskIDs {
		if id <= 0 {
			return nil, nil, fmt.Errorf("%w: task id must be positive", ErrTaskCategoryInvalid)
		}
	}
	if categoryID != nil && *categoryID <= 0 {
		return nil, nil, fmt.Errorf("%w: category id must be positive", ErrTaskCategoryInvalid)
	}
	var updated []int64
	var category *TaskCategory
	err := withTx(d, func(tx *sql.Tx) error {
		if categoryID != nil {
			if ok, err := queryScalar[bool](tx, `SELECT EXISTS(SELECT 1 FROM task_categories WHERE id=$1)`, *categoryID); err != nil {
				return err
			} else if !ok {
				return ErrTaskCategoryNotFound
			}
		}
		var err error
		updated, err = queryScalars[int64](tx, `UPDATE tasks SET category_id=$2 WHERE id=ANY($1::bigint[]) AND deleted_at IS NULL RETURNING id`, taskIDs, categoryID)
		if err != nil {
			return err
		}
		if categoryID != nil {
			c, err := scanTaskCategory(tx.QueryRow(taskCategoryByID, *categoryID))
			if err != nil {
				return err
			}
			category = &c
		}
		return nil
	})
	return nonNil(updated), category, err
}
