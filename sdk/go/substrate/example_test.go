package substrate_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/sdk/go/substrate"
)

func Example() {
	ctx := context.Background()
	c, err := substrate.New("http://localhost:8080", os.Getenv("SUBSTRATE_KEY"))
	if err != nil {
		log.Fatal(err)
	}
	sb, err := c.Sandboxes().Create(ctx, substrate.CreateOptions{TemplateName: "demo"})
	if err != nil {
		log.Fatal(err)
	}
	defer c.Sandboxes().Delete(ctx, sb.ID)

	res, err := c.Run(ctx, sb.ID, []string{"wc", "-c"}, substrate.ExecOptions{
		Stdin:   strings.NewReader("hello"),
		Timeout: time.Minute,
	})
	if errors.Is(err, substrate.ErrTimeout) {
		log.Fatal("too slow")
	} else if err != nil {
		log.Fatal(err)
	}
	fmt.Println(res.ExitCode, res.Output)
}
