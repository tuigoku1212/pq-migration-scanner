module example.com/fixture

go 1.24

godebug tlsmlkem=0 // expect: pq.disabled unspecified key-exchange
